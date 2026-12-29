use crate::{
    entry_hash, sign_recommendation, verify_recommendation, Recommendation, SignedRecommendation,
    MAX_BATCH,
};
use anyhow::{ensure, Context, Result};
use fs2::FileExt;
use sentinel_core::{unix_ms, BoundedStr, FleetConfig, FleetPeerRole};
use sentinel_store::{AuditEntry, AuditLog, MAX_RECORD_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    pub host_id: String,
    pub seq: u64,
    pub head: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordBatch {
    pub host_id: String,
    pub records: Vec<AuditEntry>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub host_id: String,
    pub seq: u64,
    pub head: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostStatus {
    pub host_id: String,
    pub records: u64,
    pub head: String,
    pub last_event_ms: u64,
    pub last_seen_ms: u64,
    pub stale: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HubSnapshot {
    pub hosts: Vec<HostStatus>,
    pub recent_activity: Vec<Value>,
    pub recommendations: usize,
    pub bytes: u64,
    pub max_bytes: u64,
    pub poisoned: bool,
}
#[derive(Clone)]
pub struct HubHandle {
    pub(crate) report_key: Arc<sentinel_crypto::evidence::Signer>,
    pub(crate) inner: Arc<Mutex<HubState>>,
}
impl HubHandle {
    pub fn posture(&self, tls: &Value, budget: usize) -> Result<Value> {
        let state = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("fleet lock poisoned"))?;
        let mut rows = Vec::new();
        let mut used = 0;
        for id in state.hosts.keys() {
            let row = crate::posture::row(
                id,
                state.postures.get(id).unwrap_or(&Value::Null),
                &tls["peers"][id],
                unix_ms(),
            );
            used += serde_json::to_vec(&row)?.len() + 1;
            if used > budget {
                break;
            }
            rows.push(row);
        }
        Ok(json!({"schema_version":1,"omitted":state.hosts.len()-rows.len(),"hosts":rows}))
    }

    pub fn snapshot(&self) -> Result<HubSnapshot> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("fleet lock poisoned"))?
            .snapshot())
    }
}
struct HostJournal {
    path: PathBuf,
    index_path: PathBuf,
    seq: u64,
    head: String,
    last_event_ms: u64,
    last_seen_ms: u64,
    bytes: u64,
}
pub(crate) struct HubState {
    config: FleetConfig,
    dir: PathBuf,
    hosts: BTreeMap<String, HostJournal>,
    recent: VecDeque<Value>,
    postures: BTreeMap<String, Value>,
    recommendations: VecDeque<SignedRecommendation>,
    reporters: HashMap<IpAddr, BTreeMap<String, u64>>,
    anchors: AuditLog,
    poisoned: bool,
    _lock: File,
}

pub(crate) fn open(config: &FleetConfig, state_dir: &Path) -> Result<HubHandle> {
    let dir = state_dir.join("fleet-hub");
    crate::private_dir(&dir)?;
    crate::private_dir(&dir.join("hosts"))?;
    crate::private_dir(&dir.join("anchors"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let lock = private_open(&dir.join("hub.lock"), true)?;
    lock.try_lock_exclusive()
        .context("fleet hub state already in use")?;
    let anchors = AuditLog::open(&dir.join("anchors"), config.max_disk_bytes)?;
    let mut state = HubState {
        config: config.clone(),
        dir,
        hosts: BTreeMap::new(),
        recent: VecDeque::new(),
        postures: BTreeMap::new(),
        recommendations: VecDeque::new(),
        reporters: HashMap::new(),
        anchors,
        poisoned: false,
        _lock: lock,
    };
    for peer in config
        .peers
        .iter()
        .filter(|p| p.role == FleetPeerRole::Agent)
    {
        if state.hosts.contains_key(&peer.host_id) {
            continue;
        }
        let host_dir = state.dir.join("hosts").join(&peer.host_id);
        crate::private_dir(&host_dir)?;
        let path = host_dir.join("audit.jsonl");
        if let Ok(meta) = fs::symlink_metadata(&path) {
            ensure!(
                meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() <= config.max_disk_bytes,
                "invalid or oversized fleet host journal"
            );
        }
        let summary = sentinel_store::verify(&path)?;
        ensure!(
            summary.records <= config.max_records_per_host,
            "existing fleet host exceeds record cap"
        );
        let mut last = 0;
        let index_path = host_dir.join("audit.hashes");
        let index_tmp = host_dir.join("audit.hashes.rebuild");
        let mut index = private_open(&index_tmp, false)?;
        read_entries(&path, |entry| {
            last = entry.ts_ms;
            index.write_all(&hex::decode(&entry.hash)?)?;
            state.push_recent(&peer.host_id, &entry);
            Ok(())
        })?;
        index.sync_all()?;
        fs::rename(&index_tmp, &index_path)?;
        File::open(&host_dir)?.sync_all()?;
        let beat_path = host_dir.join("heartbeat.json");
        if let Ok(meta) = fs::symlink_metadata(&beat_path) {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= 4096,
                "invalid fleet heartbeat state"
            );
        }
        let last_seen = fs::read_to_string(beat_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v["last_seen_ms"].as_u64())
            .unwrap_or(0);
        state.hosts.insert(
            peer.host_id.clone(),
            HostJournal {
                path,
                index_path,
                seq: summary.records,
                head: summary.head,
                last_event_ms: last,
                last_seen_ms: last_seen,
                bytes: summary.bytes + summary.records * 32,
            },
        );
    }
    let recommendation_path = state.dir.join("recommendations.jsonl");
    if recommendation_path.is_file() {
        let mut rows = Vec::new();
        read_lines(&recommendation_path, |line| {
            rows.push(serde_json::from_slice::<SignedRecommendation>(line)?);
            ensure!(
                rows.len() <= 1024,
                "too many persisted fleet recommendations"
            );
            Ok(())
        })?;
        for row in rows {
            if let Some(key) = &config.recommendations_public_key {
                if verify_recommendation(&row, key, unix_ms()).is_ok() {
                    state.recommendations.push_back(row);
                }
            }
        }
    }
    ensure!(
        state.total_bytes()? <= config.max_disk_bytes,
        "existing fleet state exceeds disk cap"
    );
    let signer = match &config.evidence_key {
        Some(path) => sentinel_crypto::evidence::Signer::load(path)?,
        None => sentinel_crypto::evidence::Signer::ephemeral()?,
    };
    Ok(HubHandle {
        report_key: Arc::new(signer),
        inner: Arc::new(Mutex::new(state)),
    })
}

impl HubState {
    fn total_bytes(&self) -> Result<u64> {
        Ok(self.hosts.values().map(|h| h.bytes).sum::<u64>()
            + self.anchors.summary().bytes
            + fs::metadata(self.dir.join("recommendations.jsonl"))
                .map(|m| m.len())
                .unwrap_or(0))
    }
    pub(crate) fn snapshot(&self) -> HubSnapshot {
        let now = unix_ms();
        HubSnapshot {
            hosts: self
                .hosts
                .iter()
                .map(|(id, h)| HostStatus {
                    host_id: id.clone(),
                    records: h.seq,
                    head: h.head.clone(),
                    last_event_ms: h.last_event_ms,
                    last_seen_ms: h.last_seen_ms,
                    stale: now.saturating_sub(h.last_seen_ms) > self.config.heartbeat_secs * 3000,
                })
                .collect(),
            recent_activity: self.recent.iter().rev().take(24).cloned().collect(),
            recommendations: self
                .recommendations
                .iter()
                .filter(|r| r.recommendation.expires_ms > now)
                .count(),
            bytes: self.total_bytes().unwrap_or(0),
            max_bytes: self.config.max_disk_bytes,
            poisoned: self.poisoned,
        }
    }
    fn push_recent(&mut self, id: &str, entry: &AuditEntry) {
        if entry.payload["type"] == "pqc_posture" {
            if let Some(summary) = crate::posture::sanitize(&entry.payload["summary"]) {
                self.postures.insert(id.to_owned(), summary);
            }
        }
        let event = &entry.payload["event"];
        self.recent.push_back(json!({"host_id":id,"seq":entry.seq,"ts_ms":entry.ts_ms,"type":entry.payload["type"],"sensor":event["sensor"],"service":event["service"],"src":event["src"],"score":entry.payload["finding"]["score"],"action":entry.payload["decision"]["action"],"head":entry.hash}));
        while self.recent.len() > 256 {
            self.recent.pop_front();
        }
    }
    pub(crate) fn ingest(
        &mut self,
        authenticated_host: &str,
        batch: RecordBatch,
    ) -> Result<Receipt> {
        ensure!(!self.poisoned, "fleet journal poisoned after I/O failure");
        ensure!(
            batch.host_id == authenticated_host,
            "certificate host identity mismatch"
        );
        ensure!(
            !batch.records.is_empty() && batch.records.len() <= MAX_BATCH,
            "fleet batch must contain 1..32 records"
        );
        let host = self
            .hosts
            .get(authenticated_host)
            .context("unregistered fleet host")?;
        let mut seq = host.seq;
        let mut head = host.head.clone();
        let mut bytes = Vec::new();
        let mut new_entries = Vec::new();
        for entry in batch.records {
            ensure!(
                entry.hash == entry.id && entry_hash(&entry)? == entry.hash,
                "fleet record hash invalid"
            );
            if entry.seq <= host.seq {
                let existing = hash_at(&host.index_path, entry.seq)?;
                ensure!(existing == entry.id, "conflicting fleet duplicate");
                continue;
            }
            ensure!(
                entry.seq == seq + 1 && entry.previous_hash == head,
                "fleet sequence/previous-head mismatch"
            );
            ensure!(
                entry.seq <= self.config.max_records_per_host,
                "fleet host record cap reached"
            );
            let mut line = serde_json::to_vec(&entry)?;
            line.push(b'\n');
            ensure!(line.len() <= MAX_RECORD_BYTES, "fleet record too large");
            bytes.extend(line);
            seq = entry.seq;
            head = entry.hash.clone();
            new_entries.push(entry);
        }
        ensure!(
            self.total_bytes()?
                .saturating_add(bytes.len() as u64)
                .saturating_add(new_entries.len() as u64 * 32)
                <= self.config.max_disk_bytes,
            "fleet disk cap reached"
        );
        if !bytes.is_empty() {
            let mut file = private_open(&host.path, true)?;
            let mut index = private_open(&host.index_path, true)?;
            let index_bytes = new_entries
                .iter()
                .map(|e| hex::decode(&e.hash))
                .collect::<std::result::Result<Vec<_>, _>>()?
                .concat();
            if let Err(error) = file
                .write_all(&bytes)
                .and_then(|_| file.sync_all())
                .and_then(|_| index.write_all(&index_bytes))
                .and_then(|_| index.sync_all())
            {
                self.poisoned = true;
                return Err(error.into());
            }
            let host = self
                .hosts
                .get_mut(authenticated_host)
                .expect("checked above");
            host.seq = seq;
            host.head = head.clone();
            host.bytes += bytes.len() as u64 + index_bytes.len() as u64;
            host.last_event_ms = new_entries.last().map_or(host.last_event_ms, |e| e.ts_ms);
            for entry in new_entries {
                self.push_recent(authenticated_host, &entry);
                self.consider_report(authenticated_host, &entry)?;
            }
        }
        let host = self
            .hosts
            .get_mut(authenticated_host)
            .expect("checked above");
        host.last_seen_ms = unix_ms();
        Ok(Receipt {
            host_id: authenticated_host.into(),
            seq: host.seq,
            head: host.head.clone(),
        })
    }
    pub(crate) fn heartbeat(
        &mut self,
        authenticated_host: &str,
        beat: Heartbeat,
    ) -> Result<Receipt> {
        ensure!(
            beat.host_id == authenticated_host,
            "certificate heartbeat identity mismatch"
        );
        let host = self
            .hosts
            .get(authenticated_host)
            .context("unregistered fleet host")?;
        ensure!(
            beat.seq == host.seq && beat.head == host.head,
            "heartbeat does not match durable remote head"
        );
        let now = unix_ms();
        let payload = json!({"type":"fleet_anchor","host_id":authenticated_host,"seq":host.seq,"head":host.head,"seen_ms":now});
        ensure!(
            self.total_bytes()?.saturating_add(2048) <= self.config.max_disk_bytes,
            "fleet anchor disk cap reached"
        );
        self.anchors.append(payload)?;
        let host = self
            .hosts
            .get_mut(authenticated_host)
            .expect("checked above");
        host.last_seen_ms = now;
        atomic_json(
            &host.path.parent().expect("hostdir").join("heartbeat.json"),
            &json!({"last_seen_ms":now}),
        )?;
        Ok(Receipt {
            host_id: authenticated_host.into(),
            seq: host.seq,
            head: host.head.clone(),
        })
    }
    fn consider_report(&mut self, id: &str, entry: &AuditEntry) -> Result<()> {
        if !self.config.allow_auto_block || self.config.signing_key_file.is_none() {
            return Ok(());
        }
        let p = &entry.payload;
        if p["type"] != "event"
            || p["event"]["verified_src"] != true
            || p["finding"]["score"].as_u64().unwrap_or(0) < 100
            || !matches!(
                p["decision"]["action"].as_str(),
                Some("block" | "would_block")
            )
        {
            return Ok(());
        }
        let Some(target) = p["event"]["src"]
            .as_str()
            .and_then(|s| s.parse::<IpAddr>().ok())
        else {
            return Ok(());
        };
        let target = sentinel_core::canonical_ip(target);
        let now = unix_ms();
        self.reporters.retain(|_, hosts| {
            hosts.retain(|_, t| now.saturating_sub(*t) < 600_000);
            !hosts.is_empty()
        });
        if !self.reporters.contains_key(&target) && self.reporters.len() >= 4096 {
            return Ok(());
        }
        let hosts = self.reporters.entry(target).or_default();
        hosts.insert(id.into(), now);
        if hosts.len() < 2
            || self
                .recommendations
                .iter()
                .any(|r| r.recommendation.target == target && r.recommendation.expires_ms > now)
        {
            return Ok(());
        }
        let evidence_hosts = hosts.keys().take(64).cloned().collect::<Vec<_>>();
        let rec=Recommendation{id:hex::encode(Sha256::digest(serde_json::to_vec(&(target,now,&evidence_hosts))?)),issued_ms:now,expires_ms:now+300_000,target,ttl_secs:600,reason:BoundedStr::new("deterministic attack independently observed by at least two authenticated fleet hosts"),evidence_hosts};
        let signed = sign_recommendation(
            self.config.signing_key_file.as_deref().expect("checked"),
            rec,
        )?;
        self.publish(signed)?;
        Ok(())
    }
    pub(crate) fn publish(&mut self, signed: SignedRecommendation) -> Result<()> {
        let key = self
            .config
            .recommendations_public_key
            .as_deref()
            .context("fleet recommendation verification not configured")?;
        verify_recommendation(&signed, key, unix_ms())?;
        self.recommendations
            .retain(|r| r.recommendation.expires_ms > unix_ms());
        if let Some(existing) = self
            .recommendations
            .iter()
            .find(|r| r.recommendation.id == signed.recommendation.id)
        {
            ensure!(
                serde_json::to_vec(existing)? == serde_json::to_vec(&signed)?,
                "conflicting signed recommendation ID"
            );
            return Ok(());
        }
        ensure!(
            self.recommendations.len() < 1024,
            "fleet active recommendation cap reached"
        );
        let mut rows = self.recommendations.clone();
        rows.push_back(signed);
        let bytes = rows
            .iter()
            .map(|r| {
                serde_json::to_vec(r).map(|mut v| {
                    v.push(b'\n');
                    v
                })
            })
            .collect::<std::result::Result<Vec<_>, _>>()?
            .concat();
        let old = fs::metadata(self.dir.join("recommendations.jsonl"))
            .map(|m| m.len())
            .unwrap_or(0);
        ensure!(
            self.total_bytes()?
                .saturating_sub(old)
                .saturating_add(bytes.len() as u64)
                <= self.config.max_disk_bytes,
            "fleet recommendation disk cap reached"
        );
        atomic_bytes(&self.dir.join("recommendations.jsonl"), &bytes)?;
        self.recommendations = rows;
        Ok(())
    }
    pub(crate) fn recommendations(&self) -> Vec<SignedRecommendation> {
        self.recommendations
            .iter()
            .filter(|r| r.recommendation.expires_ms > unix_ms())
            .rev()
            .take(64)
            .cloned()
            .collect()
    }
}

pub(crate) fn read_entries(
    path: &Path,
    mut visit: impl FnMut(AuditEntry) -> Result<()>,
) -> Result<()> {
    read_lines(path, |line| visit(serde_json::from_slice(line)?))
}
fn read_lines(path: &Path, mut visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let mut reader = match File::open(path) {
        Ok(f) => BufReader::new(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    loop {
        let mut bytes = Vec::new();
        let n = (&mut reader)
            .take((MAX_RECORD_BYTES + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        if n == 0 {
            break;
        }
        ensure!(
            n <= MAX_RECORD_BYTES && bytes.last() == Some(&b'\n'),
            "incomplete or oversized fleet journal line"
        );
        visit(&bytes)?;
    }
    Ok(())
}
fn hash_at(path: &Path, seq: u64) -> Result<String> {
    ensure!(seq > 0, "invalid duplicate sequence");
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start((seq - 1) * 32))?;
    let mut hash = [0; 32];
    file.read_exact(&mut hash)?;
    Ok(hex::encode(hash))
}

pub(crate) fn private_open(path: &Path, append: bool) -> Result<File> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "invalid fleet state file"
        );
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    if append {
        opts.read(true).append(true);
    } else {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}
pub(crate) fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    atomic_bytes(path, &serde_json::to_vec(value)?)
}
pub(crate) fn atomic_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let temp = path.with_extension("tmp");
    let mut file = private_open(&temp, false)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    File::open(path.parent().context("fleet pathparent")?)?.sync_all()?;
    Ok(())
}

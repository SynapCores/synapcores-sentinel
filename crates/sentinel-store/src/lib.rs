#![forbid(unsafe_code)]

//! A bounded, fsynced local journal and a parameterized SynapCores outbox.
//! The hash chain detects accidental edits relative to a trusted chain head;
//! it cannot protect against an attacker rewriting both the file and head.
use anyhow::{bail, ensure, Context, Result};
use fs2::FileExt;
use sentinel_core::SynapcoresConfig;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const MAX_RECORD_BYTES: usize = 32 * 1024;
pub const MAX_APPEND_BATCH: usize = 64;
pub const MAX_BATCH_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS sentinel_records (id TEXT PRIMARY KEY, seq INTEGER, ts_ms INTEGER, previous_hash TEXT, hash TEXT, payload TEXT)";
pub const INSERT: &str = "INSERT INTO sentinel_records (id,seq,ts_ms,previous_hash,hash,payload) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts_ms: u64,
    pub id: String,
    pub previous_hash: String,
    pub payload: Value,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditSummary {
    pub records: u64,
    pub bytes: u64,
    pub head: String,
}

fn hash(seq: u64, ts_ms: u64, previous_hash: &str, payload: &Value) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&(
        seq,
        ts_ms,
        previous_hash,
        payload,
    ))?)))
}

fn private_open(path: &Path, append: bool) -> Result<File> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        ensure!(
            !metadata.file_type().is_symlink(),
            "refusing symlink: {}",
            path.display()
        );
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true);
    if append {
        options.append(true);
    } else {
        options.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Refuses incomplete final lines rather than silently destroying forensic data.
pub fn verify(path: &Path) -> Result<AuditSummary> {
    let mut summary = AuditSummary {
        records: 0,
        bytes: 0,
        head: GENESIS.to_owned(),
    };
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(summary),
        Err(e) => return Err(e.into()),
    };
    let mut reader = BufReader::new(file);
    loop {
        let mut bytes = Vec::new();
        let count = (&mut reader)
            .take((MAX_RECORD_BYTES + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        if count == 0 {
            break;
        }
        ensure!(
            count <= MAX_RECORD_BYTES,
            "audit record exceeds bound at sequence {}",
            summary.records + 1
        );
        ensure!(
            bytes.last() == Some(&b'\n'),
            "incomplete audit tail at sequence {}; preserve the original and repair explicitly",
            summary.records + 1
        );
        let entry: AuditEntry = serde_json::from_slice(&bytes).context("invalid audit JSON")?;
        ensure!(entry.seq == summary.records + 1, "audit sequence gap");
        ensure!(
            entry.previous_hash == summary.head,
            "audit previous hash mismatch"
        );
        let expected = hash(entry.seq, entry.ts_ms, &entry.previous_hash, &entry.payload)?;
        ensure!(
            entry.hash == expected && entry.id == expected,
            "audit record hash mismatch"
        );
        summary.head = entry.hash;
        summary.records += 1;
        summary.bytes += count as u64;
    }
    Ok(summary)
}

pub struct AuditLog {
    path: PathBuf,
    cursor_path: PathBuf,
    file: File,
    summary: AuditSummary,
    max_bytes: u64,
    acknowledged: u64,
    acknowledged_offset: u64,
    poisoned: bool,
    _lock: File,
}

impl AuditLog {
    pub fn open(state_dir: &Path, max_bytes: u64) -> Result<Self> {
        ensure!(
            max_bytes >= 4096,
            "spool budget must be at least 4096 bytes"
        );
        let created = !state_dir.exists();
        fs::create_dir_all(state_dir)?;
        let metadata = fs::symlink_metadata(state_dir)?;
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "state must be a real directory"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if created {
                fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))?;
            }
            ensure!(
                fs::metadata(state_dir)?.permissions().mode() & 0o077 == 0,
                "existing state directory must be private (0700); permissions were not changed"
            );
        }
        let path = state_dir.join("audit.jsonl");
        let cursor_path = state_dir.join("synapcores.cursor");
        let lock = private_open(&state_dir.join("audit.lock"), true)?;
        lock.try_lock_exclusive()
            .context("state directory already has an active audit writer")?;
        let summary = verify(&path)?;
        ensure!(
            summary.bytes <= max_bytes,
            "existing audit exceeds configured spool budget"
        );
        if let Ok(metadata) = fs::symlink_metadata(&cursor_path) {
            ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() < 128,
                "invalid cursor file"
            );
        }
        let acknowledged: u64 = match fs::read_to_string(&cursor_path) {
            Ok(text) => {
                ensure!(text.len() < 128, "invalid cursor");
                text.trim().parse().context("invalid cursor")?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e.into()),
        };
        ensure!(
            acknowledged <= summary.records,
            "cursor exceeds audit record count"
        );
        let file = private_open(&path, true)?;
        let mut acknowledged_offset = 0;
        if acknowledged > 0 {
            let mut reader = BufReader::new(File::open(&path)?);
            for _ in 0..acknowledged {
                let mut bytes = Vec::new();
                let count = (&mut reader)
                    .take((MAX_RECORD_BYTES + 1) as u64)
                    .read_until(b'\n', &mut bytes)?;
                ensure!(
                    count > 0 && count <= MAX_RECORD_BYTES && bytes.last() == Some(&b'\n'),
                    "invalid audit cursor offset"
                );
                acknowledged_offset += count as u64;
            }
        }
        sync_dir(state_dir)?;
        Ok(Self {
            path,
            cursor_path,
            file,
            summary,
            max_bytes,
            acknowledged,
            acknowledged_offset,
            poisoned: false,
            _lock: lock,
        })
    }

    pub fn append(&mut self, payload: Value) -> Result<AuditEntry> {
        self.append_batch(vec![payload])?
            .into_iter()
            .next()
            .context("empty single-record append")
    }

    /// Validates and serializes a bounded chain extension before touching disk.
    /// One write + fsync commits up to 64 records; validation errors commit none.
    /// An I/O failure can leave an incomplete tail and poisons further writes.
    pub fn append_batch(&mut self, payloads: Vec<Value>) -> Result<Vec<AuditEntry>> {
        ensure!(!self.poisoned, "audit writer is poisoned after an I/O failure; preserve and verify the file before restarting");
        ensure!(
            payloads.len() <= MAX_APPEND_BATCH,
            "audit batch exceeds 64 records"
        );
        if payloads.is_empty() {
            return Ok(Vec::new());
        }
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_millis()
            .try_into()?;
        let mut seq = self.summary.records;
        let mut head = self.summary.head.clone();
        let mut entries = Vec::with_capacity(payloads.len());
        let mut bytes = Vec::new();
        for payload in payloads {
            seq = seq.checked_add(1).context("audit sequence exhausted")?;
            let hash = hash(seq, ts_ms, &head, &payload)?;
            let entry = AuditEntry {
                seq,
                ts_ms,
                id: hash.clone(),
                previous_hash: head,
                payload,
                hash,
            };
            let mut encoded = serde_json::to_vec(&entry)?;
            encoded.push(b'\n');
            ensure!(
                encoded.len() <= MAX_RECORD_BYTES,
                "audit record exceeds 32 KiB limit"
            );
            ensure!(
                bytes.len() + encoded.len() <= MAX_BATCH_BYTES,
                "audit batch exceeds 2 MiB limit"
            );
            bytes.extend_from_slice(&encoded);
            head = entry.hash.clone();
            entries.push(entry);
        }
        let final_bytes = self
            .summary
            .bytes
            .checked_add(bytes.len() as u64)
            .context("audit byte count exhausted")?;
        ensure!(
            final_bytes <= self.max_bytes,
            "audit spool full; rotate/archive acknowledged history explicitly"
        );
        // Any partial write or failed fsync leaves the on-disk state uncertain.
        // Never append another sequence until a restart has verified that state.
        self.poisoned = true;
        self.file
            .write_all(&bytes)
            .context("audit append failed; writer poisoned")?;
        self.file
            .sync_all()
            .context("audit sync failed; writer poisoned")?;
        self.poisoned = false;
        self.summary.records = seq;
        self.summary.head = head;
        self.summary.bytes = final_bytes;
        Ok(entries)
    }

    pub fn summary(&self) -> &AuditSummary {
        &self.summary
    }
    pub fn pending_count(&self) -> u64 {
        self.summary.records - self.acknowledged
    }

    /// Snapshot a small batch under the writer's lock, then release that lock
    /// before network I/O. Only one replay consumer may advance this cursor.
    pub fn pending_batch(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        ensure!(limit <= 500, "replay batch exceeds 500 records");
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut pending = Vec::new();
        let mut reader = BufReader::new(File::open(&self.path)?);
        reader.seek(SeekFrom::Start(self.acknowledged_offset))?;
        let mut index = self.acknowledged;
        loop {
            let mut bytes = Vec::new();
            let count = (&mut reader)
                .take((MAX_RECORD_BYTES + 1) as u64)
                .read_until(b'\n', &mut bytes)?;
            if count == 0 {
                break;
            }
            ensure!(
                count <= MAX_RECORD_BYTES && bytes.last() == Some(&b'\n'),
                "corrupt audit while replaying"
            );
            index += 1;
            let entry: AuditEntry = serde_json::from_slice(&bytes)?;
            ensure!(entry.seq == index, "replay sequence gap");
            pending.push(entry);
            if pending.len() == limit {
                break;
            }
        }
        Ok(pending)
    }

    pub fn acknowledge(&mut self, sequence: u64) -> Result<()> {
        ensure!(
            sequence <= self.summary.records,
            "acknowledgement exceeds committed audit records"
        );
        ensure!(
            sequence == self.acknowledged + 1,
            "out of order acknowledgement"
        );
        let mut reader = BufReader::new(File::open(&self.path)?);
        reader.seek(SeekFrom::Start(self.acknowledged_offset))?;
        let mut bytes = Vec::new();
        let count = (&mut reader)
            .take((MAX_RECORD_BYTES + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        ensure!(
            count > 0 && count <= MAX_RECORD_BYTES && bytes.last() == Some(&b'\n'),
            "invalid audit record during acknowledgement"
        );
        let entry: AuditEntry = serde_json::from_slice(&bytes)?;
        ensure!(entry.seq == sequence, "acknowledgement sequence mismatch");
        let temporary = self.cursor_path.with_extension("cursor.tmp");
        let mut file = private_open(&temporary, false)?;
        writeln!(file, "{sequence}")?;
        file.sync_all()?;
        fs::rename(&temporary, &self.cursor_path)?;
        sync_dir(self.cursor_path.parent().context("cursor parent")?)?;
        self.acknowledged = sequence;
        self.acknowledged_offset += count as u64;
        Ok(())
    }

    /// Sends records in order, advancing the durable cursor only after success.
    /// A crash after server commit replays the same ID with ON CONFLICT DO NOTHING.
    pub async fn replay(&mut self, client: &SynapClient, limit: usize) -> Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        let pending = self.pending_batch(limit)?;
        let mut sent = 0;
        for entry in pending {
            client.write_entry(&entry).await?;
            self.acknowledge(entry.seq)?;
            sent += 1;
        }
        Ok(sent)
    }
}

#[derive(Clone)]
pub struct SynapClient {
    http: reqwest::Client,
    endpoint: reqwest::Url,
    token: Option<String>,
}

fn read_backend_identity(path: &Path, maximum: u64, private: bool) -> Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .context("cannot open backend identity file")?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= maximum,
        "invalid backend identity file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(
            meta.nlink() == 1
                && (meta.uid() == 0 || meta.uid() == rustix::process::geteuid().as_raw()),
            "untrusted backend identity ownership or link count"
        );
        ensure!(
            meta.permissions().mode() & (if private { 0o077 } else { 0o022 }) == 0,
            "unsafe backend identity file permissions"
        );
    }
    let mut bytes = Vec::new();
    file.take(maximum + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= maximum,
        "backend identity exceeds bound"
    );
    Ok(bytes)
}

impl SynapClient {
    pub fn new(config: &SynapcoresConfig) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(config.timeout_secs.clamp(1, 120)));
        let base = match (&config.socket, &config.url) {
            (Some(socket), None) => {
                #[cfg(unix)]
                {
                    builder = builder.unix_socket(socket.as_path());
                }
                #[cfg(not(unix))]
                {
                    let _ = socket;
                    bail!("Unix sockets require Unix");
                }
                "http://localhost".to_owned()
            }
            (None, Some(url)) => url.clone(),
            _ => bail!("exactly one SynapCores transport is required"),
        };
        let mut endpoint = reqwest::Url::parse(&base)?;
        ensure!(
            endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "credentials/query/fragment forbidden in SynapCores URL"
        );
        ensure!(
            matches!(endpoint.path(), "" | "/"),
            "SynapCores URL must be an origin"
        );
        let loopback = endpoint
            .host_str()
            .and_then(|host| {
                host.trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .ok()
            })
            .is_some_and(|ip| ip.is_loopback());
        ensure!(
            endpoint.scheme() == "https"
                || (endpoint.scheme() == "http" && (config.socket.is_some() || loopback)),
            "plain HTTP requires a literal loopback address or Unix socket"
        );
        if let Some(path) = &config.ca_file {
            ensure!(
                endpoint.scheme() == "https" && config.socket.is_none(),
                "a private CA requires an HTTPS backend"
            );
            let certificate =
                reqwest::Certificate::from_pem(&read_backend_identity(path, 65536, false)?)
                    .context("invalid backend CA certificate")?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(certificate);
        }
        endpoint.set_path("/v1/query/execute");
        let token = match &config.token_file {
            Some(path) => {
                let token = String::from_utf8(read_backend_identity(path, 8192, true)?)?
                    .trim()
                    .to_owned();
                ensure!(
                    !token.is_empty() && !token.chars().any(char::is_whitespace),
                    "empty/invalid bearer token"
                );
                Some(token)
            }
            None => None,
        };
        Ok(Self {
            http: builder.build()?,
            endpoint,
            token,
        })
    }

    pub async fn query(&self, sql: &str, parameters: Value) -> Result<Value> {
        ensure!(parameters.is_array(), "SQL parameters must be an array");
        let body = json!({ "sql": sql, "parameters": parameters, "max_rows": 1000 });
        ensure!(
            serde_json::to_vec(&body)?.len() <= 100_000,
            "SQL request exceeds 100 KB limit"
        );
        let mut request = self.http.post(self.endpoint.clone()).json(&body);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let mut response = request.send().await?.error_for_status()?;
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            bail!("SynapCores response exceeds bound");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= MAX_RESPONSE_BYTES,
                "SynapCores response exceeds bound"
            );
            bytes.extend_from_slice(&chunk);
        }
        let envelope: Value =
            serde_json::from_slice(&bytes).context("invalid SynapCores response JSON")?;
        // Never trust a data field when the server also reports an error.
        if envelope.get("error").is_some_and(|error| !error.is_null())
            || envelope.get("success") == Some(&Value::Bool(false))
        {
            bail!("SynapCores reported a query error (details omitted to protect evidence)");
        }
        ensure!(
            envelope.get("truncated") != Some(&Value::Bool(true)),
            "truncated SynapCores response"
        );
        let data = envelope
            .get("data")
            .context("missing SynapCores data envelope")?;
        ensure!(
            data.get("truncated") != Some(&Value::Bool(true)),
            "truncated SynapCores result"
        );
        Ok(data.clone())
    }

    /// Schema support must be contract-tested against the deployment's pinned engine.
    pub async fn ensure_schema(&self) -> Result<()> {
        self.query(SCHEMA, json!([])).await?;
        Ok(())
    }

    pub async fn write_entry(&self, entry: &AuditEntry) -> Result<()> {
        self.query(
            INSERT,
            json!([
                entry.id,
                entry.seq,
                entry.ts_ms,
                entry.previous_hash,
                entry.hash,
                serde_json::to_string(&entry.payload)?
            ]),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn backend_identity_reads_refuse_symlinks_hardlinks_and_shared_secrets() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = temporary("identity");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, b"synthetic-token").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_backend_identity(&path, 8192, true).unwrap(),
            b"synthetic-token"
        );
        let link = dir.join("symlink");
        symlink(&path, &link).unwrap();
        assert!(read_backend_identity(&link, 8192, true).is_err());
        let hard = dir.join("hardlink");
        std::fs::hard_link(&path, &hard).unwrap();
        assert!(read_backend_identity(&path, 8192, true).is_err());
        std::fs::remove_file(hard).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_backend_identity(&path, 8192, true).is_err());
        assert!(read_backend_identity(&path, 8192, false).is_ok());
        assert!(read_backend_identity(&path, 3, false).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
    fn temporary(name: &str) -> PathBuf {
        PathBuf::from("/tmp").join(format!(
            "sentinel-store-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn audit_survives_restart_and_detects_edits() {
        let dir = temporary("chain");
        let mut audit = AuditLog::open(&dir, 65536).unwrap();
        audit
            .append(json!({"kind":"event","src":"192.0.2.1"}))
            .unwrap();
        audit.append(json!({"kind":"would_block"})).unwrap();
        assert_eq!(audit.pending_count(), 2);
        drop(audit);
        assert_eq!(AuditLog::open(&dir, 65536).unwrap().summary().records, 2);
        let path = dir.join("audit.jsonl");
        let altered = fs::read_to_string(&path)
            .unwrap()
            .replace("192.0.2.1", "192.0.2.2");
        fs::write(&path, altered).unwrap();
        assert!(verify(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn floating_point_verdicts_survive_audit_verification_and_restart() {
        let dir = temporary("verdict-floats");
        let mut audit = AuditLog::open(&dir, 65536).unwrap();
        let mut written = Vec::new();
        // json! serializes f32 through Value's f64 number representation.
        // Its exact decimal must parse back to the same f64 before rehashing.
        for confidence in [0.52f32, 0.85f32, 0.98f32, 0.97f32, 0.91f32, 0.4f32, 0.78f32] {
            let entry = audit.append(json!({"type":"triage","verdict":{
                    "verdict":"suspicious","confidence":confidence,"category":"scan",
                    "recommend":"notify","ttl_secs":null,"rationale":"Synthetic fractional confidence regression"
                }})).unwrap();
            written.push(entry);
        }
        // Outbox replay must preserve the same payload that the journal hashed.
        let replayed = audit.pending_batch(7).unwrap();
        assert_eq!(replayed.len(), written.len());
        for (original, replay) in written.iter().zip(&replayed) {
            assert_eq!(original.payload, replay.payload);
            assert_eq!(original.id, replay.id);
            assert_eq!(
                hash(
                    replay.seq,
                    replay.ts_ms,
                    &replay.previous_hash,
                    &replay.payload
                )
                .unwrap(),
                replay.hash
            );
        }
        let expected_head = audit.summary().head.clone();
        let path = dir.join("audit.jsonl");
        let verification = verify(&path);
        assert!(
            verification.is_ok(),
            "freshly written fractional verdicts must verify: {verification:?}"
        );
        assert_eq!(verification.unwrap().head, expected_head);
        drop(audit);
        let reopened = AuditLog::open(&dir, 65536).unwrap();
        assert_eq!(reopened.summary().records, 7);
        assert_eq!(reopened.summary().head, expected_head);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn partial_tail_and_full_spool_are_explicit_errors() {
        let dir = temporary("full");
        let mut audit = AuditLog::open(&dir, 32768).unwrap();
        audit.append(json!({"data":"x".repeat(20_000)})).unwrap();
        assert!(audit.append(json!({"data":"x".repeat(20_000)})).is_err());
        assert!(audit.append(json!({"data":"x".repeat(40_000)})).is_err());
        drop(audit);
        let path = dir.join("audit.jsonl");
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"seq\":2")
            .unwrap();
        assert!(verify(&path)
            .unwrap_err()
            .to_string()
            .contains("incomplete audit tail"));
        assert!(AuditLog::open(&dir, 65536).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    async fn mock_once(listener: &tokio::net::UnixListener, response: &str) -> Value {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let header_end;
        loop {
            let mut chunk = [0; 4096];
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&chunk[..n]);
            if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = position + 4;
                break;
            }
        }
        let headers = std::str::from_utf8(&bytes[..header_end]).unwrap();
        let length: usize = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .map(|value| value.trim().parse().unwrap())
            })
            .unwrap();
        while bytes.len() < header_end + length {
            let mut chunk = [0; 4096];
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&chunk[..n]);
        }
        let request = serde_json::from_slice(&bytes[header_end..header_end + length]).unwrap();
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}", response.len()).as_bytes()).await.unwrap();
        request
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn outage_preserves_cursor_and_replay_uses_parameters() {
        let dir = temporary("replay");
        let mut audit = AuditLog::open(&dir, 65536).unwrap();
        let entry = audit
            .append(json!({"untrusted":"'); DROP TABLE sentinel_records; --"}))
            .unwrap();
        let socket = dir.join("db.sock");
        let config = SynapcoresConfig {
            socket: Some(socket.clone()),
            url: None,
            timeout_secs: 1,
            ..SynapcoresConfig::default()
        };
        let client = SynapClient::new(&config).unwrap();
        assert!(audit.replay(&client, 32).await.is_err());
        assert_eq!(audit.pending_count(), 1);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let bad = mock_once(
                &listener,
                r#"{"data":{"rows":[]},"error":{"message":"bad"}}"#,
            )
            .await;
            let good = mock_once(&listener, r#"{"data":{"rows_affected":1},"error":null}"#).await;
            (bad, good)
        });
        assert!(audit.replay(&client, 32).await.is_err());
        assert_eq!(audit.pending_count(), 1);
        assert_eq!(audit.replay(&client, 32).await.unwrap(), 1);
        let (bad, good) = server.await.unwrap();
        assert_eq!(bad["sql"], INSERT);
        assert_eq!(good["parameters"][0], entry.id);
        assert!(!good["sql"].as_str().unwrap().contains("DROP"));
        assert!(good["parameters"][5].as_str().unwrap().contains("DROP"));
        drop(audit);
        assert_eq!(AuditLog::open(&dir, 65536).unwrap().pending_count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn remote_plaintext_and_redirect_credentials_are_rejected() {
        let mut config = SynapcoresConfig {
            socket: None,
            ..SynapcoresConfig::default()
        };
        for url in [
            "http://example.com",
            "http://localhost:8080",
            "http://user:secret@127.0.0.1",
            "http://127.0.0.1?token=x",
        ] {
            config.url = Some(url.to_owned());
            assert!(SynapClient::new(&config).is_err());
        }
    }

    #[test]
    fn lock_allows_only_one_writer_and_releases_on_drop() {
        let dir = temporary("lock");
        let audit = AuditLog::open(&dir, 65536).unwrap();
        assert!(AuditLog::open(&dir, 65536).is_err());
        drop(audit);
        drop(AuditLog::open(&dir, 65536).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn io_failure_poisons_writer_and_invalid_acks_do_not_advance_cursor() {
        let dir = temporary("poison");
        let mut audit = AuditLog::open(&dir, 65536).unwrap();
        assert!(audit.acknowledge(1).is_err());
        audit.append(json!({"message":"committed"})).unwrap();
        assert!(audit.acknowledge(2).is_err());
        assert_eq!(audit.pending_count(), 1);
        audit.file = File::open(&audit.path).unwrap(); // real write failure on a read-only descriptor
        assert!(audit.append(json!({"message":"must fail"})).is_err());
        assert!(audit.poisoned);
        assert!(audit
            .append(json!({"message":"must stay refused"}))
            .unwrap_err()
            .to_string()
            .contains("poisoned"));
        drop(audit);
        assert_eq!(verify(&dir.join("audit.jsonl")).unwrap().records, 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cursor_offset_survives_restart_and_advances_linearly() {
        let dir = temporary("offset");
        let mut audit = AuditLog::open(&dir, 65536).unwrap();
        for index in 0..5 {
            audit.append(json!({"index":index})).unwrap();
        }
        audit.acknowledge(1).unwrap();
        audit.acknowledge(2).unwrap();
        let offset = audit.acknowledged_offset;
        assert!(offset > 0);
        assert_eq!(
            audit
                .pending_batch(2)
                .unwrap()
                .iter()
                .map(|entry| entry.seq)
                .collect::<Vec<_>>(),
            [3, 4]
        );
        drop(audit);
        let mut audit = AuditLog::open(&dir, 65536).unwrap();
        assert_eq!(audit.acknowledged_offset, offset);
        audit.acknowledge(3).unwrap();
        assert!(audit.acknowledged_offset > offset);
        assert_eq!(audit.pending_batch(1).unwrap()[0].seq, 4);
        drop(audit);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn batch_commit_is_durable_and_validation_never_writes_partial_batches() {
        let dir = temporary("batch");
        let mut audit = AuditLog::open(&dir, 65536).unwrap();
        let entries = audit
            .append_batch((0..10).map(|index| json!({"index":index})).collect())
            .unwrap();
        assert_eq!(entries.len(), 10);
        assert_eq!(entries[0].seq, 1);
        assert_eq!(entries[9].seq, 10);
        assert_eq!(entries[1].previous_hash, entries[0].hash);
        let size = fs::metadata(&audit.path).unwrap().len();
        assert!(audit
            .append_batch(vec![
                json!({"valid":true}),
                json!({"huge":"x".repeat(40000)}),
                json!({"valid":true})
            ])
            .is_err());
        assert!(audit.append_batch(vec![json!({}); 65]).is_err());
        assert_eq!(fs::metadata(&audit.path).unwrap().len(), size);
        assert_eq!(audit.summary.records, 10);
        assert!(audit.append_batch(Vec::new()).unwrap().is_empty());
        drop(audit);
        let reopened = AuditLog::open(&dir, 65536).unwrap();
        assert_eq!(reopened.summary.records, 10);
        assert_eq!(reopened.pending_count(), 10);
        drop(reopened);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn batch_spool_capacity_is_checked_before_any_record_is_written() {
        let dir = temporary("batch-full");
        let mut audit = AuditLog::open(&dir, 4096).unwrap();
        assert!(audit
            .append_batch(vec![json!({"data":"x".repeat(2000)}); 3])
            .is_err());
        assert_eq!(audit.summary.records, 0);
        assert_eq!(fs::metadata(&audit.path).unwrap().len(), 0);
        audit.append(json!({"still_healthy":true})).unwrap();
        assert_eq!(verify(&audit.path).unwrap().records, 1);
        drop(audit);
        fs::remove_dir_all(dir).unwrap();
    }
}

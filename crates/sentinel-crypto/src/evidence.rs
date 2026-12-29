//! Detached signatures over the exact artifact bytes. Trust keys are supplied out of band.
use anyhow::{ensure, Result};
use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub algorithm: String,
    pub public_key: String,
    pub signature: String,
}

pub struct Signer(PqdsaKeyPair);
impl Signer {
    pub fn ephemeral() -> Result<Self> {
        Ok(Self(PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map_err(
            |_| anyhow::anyhow!("ML-DSA key generation failed"),
        )?))
    }
    pub fn from_der(bytes: &[u8]) -> Result<Self> {
        Ok(Self(
            PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, bytes)
                .map_err(|_| anyhow::anyhow!("invalid ML-DSA-65 PKCS8 key"))?,
        ))
    }
    pub fn public(&self) -> String {
        hex::encode(self.0.public_key().as_ref())
    }
    pub fn sign(&self, data: &[u8]) -> Result<Signature> {
        let mut signature = vec![0; ML_DSA_65_SIGNING.signature_len()];
        let n = self
            .0
            .sign(data, &mut signature)
            .map_err(|_| anyhow::anyhow!("ML-DSA signing failed"))?;
        Ok(Signature {
            algorithm: "ML-DSA-65".into(),
            public_key: self.public(),
            signature: hex::encode(&signature[..n]),
        })
    }
}
pub fn verify(data: &[u8], signature: &Signature, trusted: &str) -> Result<()> {
    ensure!(
        signature.algorithm == "ML-DSA-65" && signature.public_key == trusted,
        "untrusted signer or algorithm"
    );
    UnparsedPublicKey::new(&ML_DSA_65, hex::decode(trusted)?)
        .verify(data, &hex::decode(&signature.signature)?)
        .map_err(|_| anyhow::anyhow!("invalid evidence signature"))
}
#[test]
fn offline_integrity() {
    let key = Signer(PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap());
    let sig = key.sign(b"report").unwrap();
    verify(b"report", &sig, &key.public()).unwrap();
    assert!(verify(b"edited", &sig, &key.public()).is_err());
    assert!(verify(b"report", &sig, "00").is_err());
}

use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

impl Signer {
    pub fn load(path: &Path) -> Result<Self> {
        crate::require_volatile(path)?;
        let info = path.symlink_metadata()?;
        ensure!(
            info.is_file() && info.permissions().mode() & 0o077 == 0 && info.len() <= 16384,
            "expected owner-only ML-DSA-65 credential"
        );
        let mut bytes = Vec::new();
        File::open(path)?.take(16385).read_to_end(&mut bytes)?;
        Self::from_der(&bytes)
    }
    pub fn generate(path: &Path) -> Result<String> {
        crate::require_volatile(path.parent().context("missing credential parent")?)?;
        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| anyhow::anyhow!("ML-DSA generation failed"))?;
        let der = key
            .to_pkcs8v1()
            .map_err(|_| anyhow::anyhow!("PKCS8 encoding failed"))?;
        write_new(path, der.as_ref())?;
        Ok(Self(key).public())
    }
}
use anyhow::Context;
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    out.write_all(bytes)?;
    out.sync_all()?;
    Ok(())
}

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
/// Store exact signed bytes as a JSON string. Replay never trusts a key from the record.
pub struct Journal {
    path: std::path::PathBuf,
    file: File,
    // Each retained entry starts at this offset with this predecessor.
    index: Vec<(u64, String, String)>,
    latest: Value,
    poisoned: bool,
    signer: Signer,
    head: String,
    limit: u64,
}
struct Replay {
    peers: Value,
    head: String,
    index: Vec<(u64, String, String)>,
}
fn replay(file: &File, public: &str, limit: u64) -> Result<Replay> {
    use std::io::{BufRead, BufReader};
    ensure!(
        file.metadata()?.len() <= limit,
        "evidence log exceeds limit"
    );
    let mut peers = json!({});
    let mut head = String::new();

    let mut index = Vec::new();
    let mut offset = 0;
    let mut through = None;
    let mut reader = BufReader::new(file);
    loop {
        let mut line = Vec::new();
        if reader.by_ref().take(32769).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        ensure!(
            line.len() <= 32768 && line.pop() == Some(b'\n'),
            "invalid evidence record length"
        );
        let row: Value = serde_json::from_slice(&line)?;
        let bytes = row["payload"]
            .as_str()
            .context("missing signed payload")?
            .as_bytes();
        verify(
            bytes,
            &serde_json::from_value(row["signature"].clone())?,
            public,
        )?;
        let payload: Value = serde_json::from_slice(bytes)?;
        let start = offset;
        offset += line.len() as u64 + 1;
        if start == 0 && payload["schema"] == "sentinel-roll-v1" {
            head = payload["resume"]
                .as_str()
                .context("invalid rollover")?
                .to_owned();
            through = Some(
                payload["through"]
                    .as_str()
                    .context("missing rollover head")?
                    .to_owned(),
            );
            continue;
        }
        ensure!(
            payload["schema"] == "sentinel-fleet-v1",
            "invalid journal schema"
        );
        ensure!(payload["previous"] == head, "evidence chain mismatch");
        let sample = &payload["sample"];
        let host = sample["host"].as_str().context("missing peer")?;
        index.push((start, head, host.to_owned()));
        peers[host] = sample.clone();
        head = hex::encode(Sha256::digest(bytes));
        if through.as_ref() == Some(&head) {
            through = None;
        }
    }
    ensure!(through.is_none(), "incomplete rollover");
    Ok(Replay { peers, head, index })
}

/// Compare a verified journal with a digest retained by an independent observer.
pub fn checkpoint(path: &Path, public: &str, previous: Option<&str>) -> Result<Value> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "regular journal required"
    );
    let log = replay(&File::open(path)?, public, 128 * 1024 * 1024)?;
    ensure!(!log.head.is_empty(), "empty journal");
    if let Some(pin) = previous {
        ensure!(
            pin.len() == 64
                && (log.head == pin || log.index.iter().any(|(_, hash, _)| hash == pin)),
            "checkpoint missing: rolled beyond retained history or journal replaced"
        );
    }
    Ok(
        json!({"schema":"sentinel-checkpoint-v1","head":log.head,"records":log.index.len(),"peers":log.peers}),
    )
}

impl Journal {
    pub fn open(path: &Path, file: File, signer: Signer, limit: u64) -> Result<(Self, Value)> {
        let Replay { peers, head, index } = replay(&file, &signer.public(), limit)?;
        Ok((
            Self {
                path: path.into(),
                index,
                latest: peers.clone(),
                poisoned: false,
                file,
                signer,
                head,
                limit,
            },
            peers,
        ))
    }
    fn record(&self, payload: &str) -> Result<Vec<u8>> {
        let mut row = serde_json::to_vec(
            &json!({"payload":payload,"signature":self.signer.sign(payload.as_bytes())?}),
        )?;
        row.push(b'\n');
        ensure!(row.len() <= 32768, "evidence record too large");
        Ok(row)
    }

    // Only expire a prefix. Preserve retained signatures byte-for-byte, bind
    // both ends of the retained range and carry quiet peers forward explicitly.
    fn roll(&mut self, reserve: u64, minimal: bool) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let dir = self.path.parent().context("missing evidence directory")?;
        let len = self.file.metadata()?.len();
        let mut first = self.index.partition_point(|entry| entry.0 < len / 2).min(
            self.index
                .len()
                .checked_sub(1)
                .context("evidence limit too small")?,
        );
        let mut seen = std::collections::HashSet::new();
        let mut keep = first;
        for (i, (_, _, host)) in self.index.iter().enumerate().rev() {
            if seen.insert(host) {
                keep = keep.min(i);
            }
        }
        // Avoid carrying large snapshots when the latest observations already fit.
        if minimal {
            first = self.index.len() - 1;
        } else if self.index[keep].0 >= len / 3 {
            first = keep;
        }
        let (start, resume, _) = &self.index[first];
        let header = self.record(
            &json!({"schema":"sentinel-roll-v1","resume":resume,"through":self.head}).to_string(),
        )?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        temp.write_all(&header)?;
        self.file.seek(SeekFrom::Start(*start))?;
        ensure!(
            std::io::copy(&mut self.file, &mut temp)? == len - start,
            "journal length changed"
        );
        let mut next = self.index[first..].to_vec();
        let mut retained = std::collections::HashSet::new();
        for (pos, _, host) in &mut next {
            *pos = *pos - start + header.len() as u64;
            retained.insert(host.clone());
        }
        let mut head = self.head.clone();
        for (host, sample) in self.latest.as_object().context("invalid peers")? {
            if retained.contains(host) {
                continue;
            }
            let payload=json!({"schema":"sentinel-fleet-v1","previous":head,"sample":sample,"checkpoint":true}).to_string();
            next.push((temp.stream_position()?, head, host.clone()));
            temp.write_all(&self.record(&payload)?)?;
            head = hex::encode(Sha256::digest(payload.as_bytes()));
        }
        if !minimal && temp.stream_position()? + reserve > self.limit {
            drop(temp);
            return self.roll(reserve, true);
        }
        ensure!(
            temp.stream_position()? + reserve <= self.limit,
            "increase evidence limit to retain every peer"
        );
        temp.as_file().sync_all()?;
        temp.persist(&self.path)?;
        self.poisoned = true;
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&self.path)?;
        File::open(dir)?.sync_all()?;
        self.file = file;
        self.index = next;
        self.head = head;
        self.poisoned = false;
        Ok(())
    }

    pub fn append(&mut self, sample: &Value) -> Result<()> {
        ensure!(!self.poisoned, "journal requires recovery");
        let host = sample["host"].as_str().context("missing peer")?;
        let mut payload =
            json!({"previous":self.head,"sample":sample,"schema":"sentinel-fleet-v1"}).to_string();
        let mut row = self.record(&payload)?;
        if self.file.metadata()?.len() + row.len() as u64 > self.limit {
            self.roll(row.len() as u64, false)?;
            payload = json!({"previous":self.head,"sample":sample,"schema":"sentinel-fleet-v1"})
                .to_string();
            row = self.record(&payload)?;
        }
        let start = self.file.metadata()?.len();
        self.poisoned = true;
        self.file.write_all(&row)?;
        self.file.sync_data()?;
        self.poisoned = false;
        self.latest[host] = sample.clone();
        self.index.push((start, self.head.clone(), host.into()));
        self.head = hex::encode(Sha256::digest(payload.as_bytes()));
        Ok(())
    }
}

#[test]
fn rolls_replays_quiet_peers_and_rejects_modified_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tls.jsonl");
    let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
        .unwrap()
        .to_pkcs8v1()
        .unwrap();
    let open = || {
        Journal::open(
            &path,
            OpenOptions::new()
                .read(true)
                .append(true)
                .create(true)
                .open(&path)?,
            Signer::from_der(key.as_ref())?,
            65536,
        )
    };
    let (mut journal, _) = open()?;
    journal.append(&json!({"host":"quiet","observed_ms":1}))?;
    journal.append(&json!({"host":"silent","observed_ms":0}))?;
    for n in 2..30 {
        journal.append(&json!({"host":"busy","observed_ms":n}))?;
        assert!(path.metadata()?.len() <= 65536);
    }
    drop(journal);
    let (journal, peers) = open()?;
    assert_eq!(peers["silent"]["observed_ms"], 0);
    assert_eq!(peers["quiet"]["observed_ms"], 1);
    assert_eq!(peers["busy"]["observed_ms"], 29);
    drop(journal);
    let bytes = std::fs::read(&path)?;
    let first = bytes.iter().position(|b| *b == b'\n').unwrap();
    std::fs::write(&path, &bytes[first + 1..])?;
    assert!(open().is_err());
    Ok(())
}

const INLINE: &str = "synapcores:sentinel:ml-dsa-65";
/// The detached form authenticates exact bytes. Inline form signs compact JSON
/// before inserting the signature (serde_json's deterministic key order).
pub fn inline(mut document: Value, signer: Option<&Signer>) -> Result<Value> {
    let temporary;
    let ephemeral = signer.is_none();
    let key = if let Some(s) = signer {
        s
    } else {
        temporary = Signer::ephemeral()?;
        &temporary
    };
    let cbom = document["bomFormat"] == "CycloneDX";
    if ephemeral {
        if cbom {
            document["metadata"]["properties"]
                .as_array_mut()
                .context("missing CBOM properties")?
                .push(
                    json!({"name":"synapcores:sentinel:signer-scope","value":"ephemeral_unpinned"}),
                );
        } else {
            document["signer_scope"] = json!("ephemeral_unpinned");
        }
    }
    let sig = key.sign(&serde_json::to_vec(&document)?)?;
    if cbom {
        document["metadata"]["properties"]
            .as_array_mut()
            .context("missing CBOM properties")?
            .push(json!({"name":INLINE,"value":serde_json::to_string(&sig)?}));
    } else {
        document["signature"] = json!(sig);
    }
    Ok(document)
}

pub fn verify_inline(mut document: Value, public: &str) -> Result<()> {
    let sig: Signature = if document["bomFormat"] == "CycloneDX" {
        let item = document["metadata"]["properties"]
            .as_array_mut()
            .and_then(Vec::pop)
            .context("missing CBOM signature")?;
        ensure!(item["name"] == INLINE, "expected final signature property");
        serde_json::from_str(item["value"].as_str().context("invalid signature")?)?
    } else {
        serde_json::from_value(
            document
                .as_object_mut()
                .and_then(|obj| obj.remove("signature"))
                .context("missing inline signature")?,
        )?
    };
    verify(&serde_json::to_vec(&document)?, &sig, public)
}

#[test]
fn signed_inline_documents_bind_contents() -> Result<()> {
    let key = Signer::ephemeral()?;
    for value in [
        json!({"items":1}),
        json!({"bomFormat":"CycloneDX","metadata":{"properties":[]}}),
    ] {
        let mut signed = inline(value, Some(&key))?;
        verify_inline(signed.clone(), &key.public())?;
        signed["items"] = json!(2);
        assert!(verify_inline(signed, &key.public()).is_err());
    }
    Ok(())
}

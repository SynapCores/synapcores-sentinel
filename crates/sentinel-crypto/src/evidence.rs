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
    file: File,
    signer: Signer,
    head: String,
    limit: u64,
}
impl Journal {
    pub fn open(file: File, signer: Signer, limit: u64) -> Result<(Self, Value)> {
        use std::io::{BufRead, BufReader};
        ensure!(
            file.metadata()?.len() <= limit,
            "evidence log exceeds limit"
        );
        let mut peers = json!({});
        let mut head = String::new();
        let public = signer.public();
        let mut reader = BufReader::new(&file);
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
                &public,
            )?;
            let payload: Value = serde_json::from_slice(bytes)?;
            ensure!(payload["previous"] == head, "evidence chain mismatch");
            let sample = &payload["sample"];
            peers[sample["host"].as_str().context("missing peer")?] = sample.clone();
            head = hex::encode(Sha256::digest(bytes));
        }
        Ok((
            Self {
                file,
                signer,
                head,
                limit,
            },
            peers,
        ))
    }
    pub fn append(&mut self, sample: &Value) -> Result<()> {
        let payload =
            json!({"previous":self.head,"sample":sample,"schema":"sentinel-fleet-v1"}).to_string();
        let mut row = serde_json::to_vec(
            &json!({"payload":payload,"signature":self.signer.sign(payload.as_bytes())?}),
        )?;
        row.push(b'\n');
        ensure!(
            row.len() <= 32768 && self.file.metadata()?.len() + row.len() as u64 <= self.limit,
            "fleet evidence capacity reached"
        );
        self.file.write_all(&row)?;
        self.file.sync_data()?;
        self.head = hex::encode(Sha256::digest(payload.as_bytes()));
        Ok(())
    }
}

#![forbid(unsafe_code)]
//! Mutual-TLS fleet telemetry and signed, expiring single-IP recommendations.
//! Host authority always comes from a CA-validated, explicitly pinned peer cert.
mod journal;
pub mod policy;
pub mod posture;
mod provision;
mod tpm;
mod transport;

pub use journal::{HubHandle, HubSnapshot};
pub use provision::{provision, provision_with_policy};

pub use tpm::TpmSigningKey;
pub use transport::{bind_hub, run_agent, BoundHub, FleetClient, FleetStats};

use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sentinel_core::{BoundedStr, FleetConfig, FleetPeerRole, FleetRole};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, net::IpAddr, path::Path};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const MAX_BATCH: usize = 32;

pub fn valid_host_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

pub fn validate_config(config: &FleetConfig) -> Result<()> {
    if !config.enabled {
        return Ok(());
    }
    ensure!(
        valid_host_id(&config.host_id),
        "fleet host_id must be 1..64 safe identifier characters"
    );
    ensure!(
        (4096..=2 * 1024 * 1024).contains(&config.max_body_bytes),
        "fleet max_body_bytes must be 4096..2MiB"
    );
    ensure!(
        (1..=1024).contains(&config.max_hosts),
        "fleet max_hosts must be 1..1024"
    );
    ensure!(
        (1..=1_000_000).contains(&config.max_records_per_host),
        "fleet record cap out of bounds"
    );
    ensure!(
        (64 * 1024..=4 * 1024 * 1024 * 1024u64).contains(&config.max_disk_bytes),
        "fleet disk cap must be 64KiB..4GiB"
    );
    ensure!(
        (1..=300).contains(&config.interval_secs) && (1..=3600).contains(&config.heartbeat_secs),
        "fleet scheduling bounds invalid"
    );
    for path in [&config.ca_file, &config.cert_file] {
        ensure!(
            path.as_ref().is_some_and(|p| p.is_file()),
            "fleet TLS CA/certificate/key files required"
        );
    }
    ensure!(
        matches!(config.key_provider.as_str(), "file" | "tpm2"),
        "fleet key_provider must be file or tpm2"
    );
    if config.reload_identity {
        ensure!(
            !config.pqc.compat_mode && config.key_provider == "file",
            "managed rotation requires strict file credentials"
        );
        ensure!(
            (config.role == FleetRole::Hub) == config.rotation_pins_file.is_some(),
            "managed hub requires a rotation pin file"
        );
    } else {
        ensure!(
            config.rotation_pins_file.is_none(),
            "rotation pins require identity reload"
        );
    }
    if config.key_provider == "file" {
        ensure!(
            config.key_file.as_ref().is_some_and(|p| p.is_file()),
            "fleet PEM key_file required"
        );
    } else {
        ensure!(
            config.role == FleetRole::Agent,
            "TPM client keys support fleet agent role only"
        );
        crate::tpm::TpmSigningKey::from_config(config)?;
    }
    let mut pins = std::collections::HashSet::new();
    let mut hosts = std::collections::HashSet::new();
    ensure!(
        config.peers.len() <= config.max_hosts + 16,
        "too many fleet peer identities"
    );
    for peer in &config.peers {
        ensure!(valid_host_id(&peer.host_id), "invalid fleet peer host_id");
        ensure!(
            peer.cert_sha256.len() == 64 && peer.cert_sha256.bytes().all(|c| c.is_ascii_hexdigit()),
            "fleet peer pin must be SHA256 DER certificate hex"
        );
        ensure!(
            pins.insert(peer.cert_sha256.to_ascii_lowercase()),
            "duplicate fleet certificate identity"
        );
        if peer.role == FleetPeerRole::Agent {
            ensure!(hosts.insert(&peer.host_id), "duplicate fleet host identity");
        }
    }
    ensure!(
        hosts.len() <= config.max_hosts
            && config
                .peers
                .iter()
                .filter(|p| p.role == FleetPeerRole::Admin)
                .count()
                <= 16,
        "fleet host/admin identity cap reached"
    );
    if config.role == FleetRole::Agent {
        let url = reqwest::Url::parse(
            config
                .hub_url
                .as_deref()
                .context("fleet agent hub_url required")?,
        )?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && matches!(url.path(), "" | "/")
                && url.query().is_none()
                && url.fragment().is_none(),
            "fleet hub_url must be a credential-free HTTPS origin"
        );
    } else {
        ensure!(
            !config.peers.is_empty(),
            "fleet hub requires pinned peer identities"
        );
    }
    if let Some(key) = &config.recommendations_public_key {
        verifying_key(key)?;
    }
    if let Some(path) = &config.signing_key_file {
        let key = load_signing_key(path)?;
        let configured = config
            .recommendations_public_key
            .as_deref()
            .context("fleet signer requires recommendations_public_key")?;
        ensure!(
            hex::encode(key.verifying_key().to_bytes()) == configured.to_ascii_lowercase(),
            "fleet recommendation signing key mismatch"
        );
    }
    ensure!(
        !config.allow_auto_block || config.recommendations_public_key.is_some(),
        "automatic fleet recommendations require a pinned signing public key"
    );
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recommendation {
    pub id: String,
    pub issued_ms: u64,
    pub expires_ms: u64,
    pub target: IpAddr,
    pub ttl_secs: u32,
    pub reason: BoundedStr<600>,
    pub evidence_hosts: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRecommendation {
    pub recommendation: Recommendation,
    pub signature: String,
}

pub fn verifying_key(hex_key: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = hex::decode(hex_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&bytes)?)
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey> {
    let raw = private_file(path, 256)?;
    let text = std::str::from_utf8(&raw)?.trim();
    let bytes: [u8; 32] = hex::decode(text)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signing seed must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub fn sign_recommendation(
    key_path: &Path,
    recommendation: Recommendation,
) -> Result<SignedRecommendation> {
    validate_recommendation(&recommendation, sentinel_core::unix_ms())?;
    let key = load_signing_key(key_path)?;
    let signature = hex::encode(key.sign(&serde_json::to_vec(&recommendation)?).to_bytes());
    Ok(SignedRecommendation {
        recommendation,
        signature,
    })
}

pub fn verify_recommendation(
    signed: &SignedRecommendation,
    public_key: &str,
    now_ms: u64,
) -> Result<()> {
    validate_recommendation(&signed.recommendation, now_ms)?;
    let signature = Signature::try_from(hex::decode(&signed.signature)?.as_slice())?;
    verifying_key(public_key)?
        .verify_strict(&serde_json::to_vec(&signed.recommendation)?, &signature)?;
    Ok(())
}

fn validate_recommendation(r: &Recommendation, now_ms: u64) -> Result<()> {
    ensure!(
        r.id.len() == 64 && r.id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid recommendation ID"
    );
    ensure!(
        r.issued_ms <= now_ms.saturating_add(30_000)
            && r.expires_ms > now_ms
            && r.expires_ms > r.issued_ms
            && r.expires_ms - r.issued_ms <= 86_400_000,
        "expired or overlong fleet recommendation"
    );
    ensure!(
        (1..=86_400).contains(&r.ttl_secs),
        "fleet TTL out of bounds"
    );
    let target = sentinel_core::canonical_ip(r.target);
    ensure!(
        !target.is_unspecified() && !target.is_loopback() && !target.is_multicast(),
        "invalid fleet target"
    );
    ensure!(
        !r.evidence_hosts.is_empty()
            && r.evidence_hosts.len() <= 64
            && r.evidence_hosts.iter().all(|h| valid_host_id(h)),
        "invalid fleet evidence hosts"
    );
    Ok(())
}

pub(crate) fn entry_hash(entry: &sentinel_store::AuditEntry) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&(
        entry.seq,
        entry.ts_ms,
        &entry.previous_hash,
        &entry.payload,
    ))?)))
}

pub(crate) fn private_file(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() <= cap,
        "invalid private fleet file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "fleet private file must be owner-only"
        );
    }
    Ok(fs::read(path)?)
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "fleet state directory cannot be a symlink"
        );
    }
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

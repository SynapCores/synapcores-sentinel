//! Feature configuration shared across trust-boundary crates.
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IntelConfig {
    pub enabled: bool,
    pub feeds: Vec<FeedConfig>,
    pub max_total_entries: usize,
    pub allow_loopback_http: bool,
}
impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            feeds: vec![],
            max_total_entries: 100_000,
            allow_loopback_http: false,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FeedConfig {
    pub name: String,
    pub url: String,
    pub format: FeedFormat,
    pub interval_secs: u64,
    pub ttl_secs: u64,
    pub max_bytes: usize,
    pub max_entries: usize,
    pub min_entries: usize,
    pub max_change_ratio: f64,
    pub min_ipv4_prefix: u8,
    pub min_ipv6_prefix: u8,
    pub weight: u32,
    pub kernel: bool,
    pub sha256: Option<String>,
    pub signature_url: Option<String>,
    pub public_key: Option<String>,
}
impl Default for FeedConfig {
    fn default() -> Self {
        Self {
            name: "spamhaus-drop-v4".into(),
            url: "https://www.spamhaus.org/drop/drop_v4.json".into(),
            format: FeedFormat::SpamhausJson,
            interval_secs: 86_400,
            ttl_secs: 172_800,
            max_bytes: 8 * 1024 * 1024,
            max_entries: 100_000,
            min_entries: 1,
            max_change_ratio: 0.5,
            min_ipv4_prefix: 16,
            min_ipv6_prefix: 32,
            weight: 100,
            kernel: true,
            sha256: None,
            signature_url: None,
            public_key: None,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedFormat {
    #[default]
    SpamhausJson,
    IpText,
    DomainText,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TriageConfig {
    pub enabled: bool,
    pub persona: String,
    pub model: Option<String>,
    pub queue_capacity: usize,
    pub max_pending: usize,
    pub max_attempts: u32,
    pub retry_base_secs: u64,
    pub timeout_secs: u64,
    pub min_confidence: f32,
    pub auto_block: bool,
    pub use_memory: bool,
    pub max_incident_age_secs: u64,
    pub generation_fallback: bool,
    /// Review detections already handled by deterministic policy, asynchronously.
    pub review_blocked: bool,
    /// Sample one ordinary verified observation per N events; zero disables sampling.
    pub benign_sample_every: u64,
}
impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            persona: "aidb-assistant".into(),
            model: None,
            queue_capacity: 256,
            max_pending: 1024,
            max_attempts: 5,
            retry_base_secs: 30,
            timeout_secs: 90,
            min_confidence: 0.8,
            auto_block: false,
            use_memory: false,
            max_incident_age_secs: 86_400,
            generation_fallback: true,
            review_blocked: false,
            benign_sample_every: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FleetConfig {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub share_pqc: bool,
    pub policy_sync: Option<PolicySync>,
    pub reload_identity: bool,
    pub rotation_pins_file: Option<PathBuf>,
    pub evidence_key: Option<PathBuf>,
    pub pqc: sentinel_crypto::Policy,
    pub enabled: bool,
    pub role: FleetRole,
    pub host_id: String,
    pub hub_url: Option<String>,
    pub bind: SocketAddr,
    pub ca_file: Option<PathBuf>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub peers: Vec<FleetPeerConfig>,
    pub max_body_bytes: usize,
    pub max_hosts: usize,
    pub max_records_per_host: u64,
    pub max_disk_bytes: u64,
    pub interval_secs: u64,
    pub heartbeat_secs: u64,
    pub recommendations_public_key: Option<String>,
    pub signing_key_file: Option<PathBuf>,
    pub allow_auto_block: bool,
    pub key_provider: String,
    pub tpm2_sign_path: Option<PathBuf>,
    pub tpm2_key_context: Option<PathBuf>,
}
impl Default for FleetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            share_pqc: false,
            policy_sync: None,
            reload_identity: false,
            rotation_pins_file: None,
            evidence_key: None,
            pqc: Default::default(),
            role: FleetRole::Agent,
            host_id: String::new(),
            hub_url: None,
            bind: "127.0.0.1:9791".parse().expect("constant"),
            ca_file: None,
            cert_file: None,
            key_file: None,
            peers: vec![],
            max_body_bytes: 2 * 1024 * 1024,
            max_hosts: 1024,
            max_records_per_host: 1_000_000,
            max_disk_bytes: 1024 * 1024 * 1024,
            interval_secs: 2,
            heartbeat_secs: 30,
            recommendations_public_key: None,
            signing_key_file: None,
            allow_auto_block: false,
            key_provider: "file".into(),
            tpm2_sign_path: None,
            tpm2_key_context: None,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySync {
    pub domain: String,
    pub public_key: PathBuf,
    pub min_revision: u64,
    pub source: Option<PathBuf>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetRole {
    #[default]
    Agent,
    Hub,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetPeerConfig {
    pub host_id: String,
    pub cert_sha256: String,
    pub role: FleetPeerRole,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetPeerRole {
    Agent,
    Admin,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoveryConfig {
    pub pqc_listeners: Vec<sentinel_pqc::probe::Listener>,
    pub pqc_include_dirs: Vec<PathBuf>,
    pub enabled: bool,
    pub auto_sensors: bool,
    pub prompt_lockdown: bool,
    pub rescan_secs: u64,
}
impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            pqc_listeners: vec![],
            pqc_include_dirs: vec![],
            auto_sensors: true,
            prompt_lockdown: true,
            rescan_secs: 86_400,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReportingConfig {
    pub enabled: bool,
    pub max_recent: usize,
    pub export_interval_secs: u64,
}
impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_recent: 256,
            export_interval_secs: 60,
        }
    }
}

#![forbid(unsafe_code)]

mod features;
pub use features::*;
mod managed;
pub use managed::*;
mod http;
pub use http::*;

use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// A UTF-8 byte-bounded string, sanitized at every construction/deserialization boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct BoundedStr<const N: usize>(String);

impl<const N: usize> BoundedStr<N> {
    pub fn new(input: impl AsRef<str>) -> Self {
        let mut out = String::new();
        for ch in input.as_ref().chars().filter(|c| !c.is_control()) {
            if out.len() + ch.len_utf8() > N {
                break;
            }
            out.push(ch);
        }
        Self(out)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<const N: usize> fmt::Display for BoundedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de, const N: usize> Deserialize<'de> for BoundedStr<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(Self::new(value))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Ssh,
    Http,
    Smtp,
    Db,
    Synapcores,
    Dns,
    Net,
    #[default]
    Host,
    Honeypot,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    AuthFail,
    AuthOk,
    Request,
    Scan,
    #[default]
    Probe,
    OutboundHit,
    HoneypotTouch,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpMeta {
    pub method: BoundedStr<16>,
    pub path: BoundedStr<512>,
    pub status: u16,
    pub user_agent: BoundedStr<256>,
    /// Classification performed before a trusted local sensor redacts request
    /// text. Contains only signature flags and a query-free path fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<HttpEvidence>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub ts_ms: u64,
    pub sensor: BoundedStr<64>,
    pub service: Service,
    pub kind: EventKind,
    pub src: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub user: Option<BoundedStr<64>>,
    pub http: Option<HttpMeta>,
    #[serde(default)]
    pub domain: Option<BoundedStr<253>>,
    pub verified_src: bool,
    pub raw: BoundedStr<2048>,
}

impl Event {
    pub fn new(
        sensor: impl AsRef<str>,
        service: Service,
        kind: EventKind,
        src: Option<IpAddr>,
    ) -> Self {
        Self {
            ts_ms: unix_ms(),
            sensor: BoundedStr::new(sensor),
            service,
            kind,
            src,
            dst_port: None,
            user: None,
            http: None,
            domain: None,
            verified_src: false,
            raw: BoundedStr::default(),
        }
    }
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    DryRun,
    Enforce,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub mode: Mode,
    pub state_dir: PathBuf,
    pub enforcer_socket: PathBuf,
    pub max_spool_bytes: u64,
    pub queue_capacity: usize,
    pub metrics_bind: SocketAddr,
    pub allowlist: Vec<IpNet>,
    pub shared_sources: Vec<IpNet>,
    pub policy: PolicyConfig,
    pub sensors: Vec<SensorConfig>,
    pub honeypots: Vec<HoneypotConfig>,
    pub synapcores: Option<SynapcoresConfig>,
    pub managed_backend: ManagedBackendConfig,
    pub intel: IntelConfig,
    pub triage: TriageConfig,
    pub fleet: FleetConfig,
    pub discovery: DiscoveryConfig,
    pub reporting: ReportingConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::DryRun,
            state_dir: PathBuf::from("./state"),
            enforcer_socket: PathBuf::from("/run/sentineld/enforcer.sock"),
            max_spool_bytes: 64 * 1024 * 1024,
            queue_capacity: 16_384,
            metrics_bind: "127.0.0.1:9789".parse().expect("constant address"),
            allowlist: Vec::new(),
            shared_sources: Vec::new(),
            policy: PolicyConfig::default(),
            sensors: Vec::new(),
            honeypots: Vec::new(),
            synapcores: None,
            managed_backend: ManagedBackendConfig::default(),
            intel: IntelConfig::default(),
            triage: TriageConfig::default(),
            fleet: FleetConfig::default(),
            discovery: DiscoveryConfig::default(),
            reporting: ReportingConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let body = std::fs::read_to_string(path.as_ref()).context("read config")?;
        if body.len() > 1024 * 1024 {
            bail!("configuration exceeds 1 MiB");
        }
        let cfg: Self = toml::from_str(&body).context("parse config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        self.managed_backend.validate()?;
        if self.triage.enabled && self.synapcores.is_none() && !self.managed_backend.enabled {
            bail!("automatic triage requires [synapcores]");
        }
        if !(1..=4096).contains(&self.reporting.max_recent)
            || !(5..=86400).contains(&self.reporting.export_interval_secs)
        {
            bail!("report max_recent must be 1..4096 and export interval 5..86400 seconds");
        }
        if self.discovery.pqc_listeners.len() > 16
            || self.discovery.pqc_include_dirs.len() > 16
            || self.discovery.pqc_listeners.iter().any(|p| {
                !p.address.ip().is_loopback()
                    || p.address.port() == 0
                    || !matches!(p.protocol.as_str(), "ssh" | "tls")
            })
        {
            bail!("PQC discovery requires bounded local listeners and directories");
        }
        if self.fleet.enabled {
            self.fleet.pqc.provider()?;
        }
        if !(60..=604800).contains(&self.discovery.rescan_secs) {
            bail!("discovery rescan interval must be 60..604800 seconds");
        }
        self.policy.validate()?;
        if self.max_spool_bytes < 4096 || self.max_spool_bytes > 1024 * 1024 * 1024 {
            bail!("max_spool_bytes must be between 4096 and 1GiB");
        }
        if self.queue_capacity == 0
            || self.queue_capacity > 65_536
            || !self.metrics_bind.ip().is_loopback()
        {
            bail!("queue_capacity must be 1..65536 and metrics_bind must be loopback");
        }
        if self.sensors.len() > 64 || self.honeypots.len() > 16 {
            bail!("at most 64 sensors and 16 honeypots are supported");
        }
        let mut names = std::collections::HashSet::new();
        for hp in &self.honeypots {
            if hp.name.is_empty() || hp.name.len() > 64 || !names.insert(&hp.name) {
                bail!("honeypot names must be unique and 1..64 bytes");
            }
            if hp.bind.port() == 0 {
                bail!("honeypot must use a fixed nonzero port");
            }
            if !hp.bind.ip().is_loopback() && !hp.public_bind {
                bail!(
                    "non-loopback honeypot {} requires public_bind = true",
                    hp.name
                );
            }
            if hp.max_connections == 0 || hp.max_connections > 1024 {
                bail!("honeypot max_connections must be 1..1024");
            }
            if !(1..=1024).contains(&hp.max_connections_per_source)
                || !(1..=100000).contains(&hp.max_new_connections_per_sec)
                || !(1..=10000).contains(&hp.max_new_connections_per_source_per_sec)
                || !(1..=65536).contains(&hp.max_tracked_sources)
            {
                bail!("honeypot source/rate limits outside bounded range");
            }
            if !(100..=30_000).contains(&hp.read_timeout_ms)
                || !(512..=65_536).contains(&hp.max_bytes)
            {
                bail!("honeypot timeout must be 100..30000 ms and max_bytes 512..65536");
            }
            if hp.banner.len() > 256 || hp.banner.contains('\0') {
                bail!("honeypot banner exceeds limit or contains NUL");
            }
        }
        for sensor in &self.sensors {
            match sensor.kind {
                SensorKind::FileTail if sensor.path.is_none() => bail!("file_tail requires path"),
                SensorKind::Journald if sensor.units.is_empty() => bail!("journald requires units"),
                _ => {}
            }
            if sensor.units.len() > 32
                || sensor
                    .units
                    .iter()
                    .any(|u| u.len() > 128 || u.starts_with('-'))
            {
                bail!("invalid journal unit list");
            }
        }
        if let Some(store) = &self.synapcores {
            if store.socket.is_some() == store.url.is_some()
                || !(1..=120).contains(&store.timeout_secs)
            {
                bail!("SynapCores requires exactly one socket or url and timeout 1..120");
            }
            if store
                .socket
                .as_ref()
                .is_some_and(|s| s.as_os_str().is_empty())
            {
                bail!("SynapCores socket is empty");
            }
            if let Some(url) = &store.url {
                let url = url::Url::parse(url).context("invalid SynapCores URL")?;
                if url.host_str().is_none()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.query().is_some()
                    || url.fragment().is_some()
                    || !matches!(url.path(), "" | "/")
                {
                    bail!(
                        "SynapCores URL must be an origin without credentials, query or fragment"
                    );
                }
                let loopback = url
                    .host_str()
                    .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                    .is_some_and(|ip| ip.is_loopback());
                if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
                    bail!("SynapCores url requires HTTPS or HTTP loopback");
                }
            }
        }
        Ok(())
    }

    pub fn is_allowlisted(&self, ip: IpAddr) -> bool {
        is_allowlisted(ip, &self.allowlist)
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

pub fn is_allowlisted(ip: IpAddr, allowlist: &[IpNet]) -> bool {
    let ip = canonical_ip(ip);
    ip.is_loopback() || ip.is_unspecified() || allowlist.iter().any(|net| contains_ip(net, ip))
}

/// Compare both wire encodings of IPv4 to prevent mapped-IPv6 policy bypasses.
pub fn contains_ip(net: &IpNet, ip: IpAddr) -> bool {
    let ip = canonical_ip(ip);
    net.contains(&ip)
        || match ip {
            IpAddr::V4(ip) => net.contains(&IpAddr::V6(ip.to_ipv6_mapped())),
            _ => false,
        }
}

/// A rejected configuration value. Always names the offending field.
#[derive(Debug)]
pub struct ConfigError {
    pub field: &'static str,
    pub requirement: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid policy field {}: {}",
            self.field, self.requirement
        )
    }
}

impl std::error::Error for ConfigError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub block_score: u32,
    pub triage_score: u32,
    pub base_ttl_secs: u32,
    pub max_ttl_secs: u32,
    pub max_blocks_per_minute: usize,
    pub max_sources: usize,
    pub ssh_failures: usize,
    pub http_scan_requests: usize,
    pub stuffing_users: usize,
    pub risk_half_life_secs: u64,
    pub risk_cap: u32,
    /// Per-service short auth thresholds; `None` falls back to `ssh_failures`.
    pub auth_failures_ssh: Option<usize>,
    pub auth_failures_db: Option<usize>,
    pub auth_failures_synapcores: Option<usize>,
    pub auth_failures_http: Option<usize>,
    /// Long-window threshold, capped at 4096 retained timestamps per service.
    /// This permits up to 16 times the largest short auth threshold.
    pub auth_failures_long: usize,
    pub auth_long_window_secs: u64,
    /// Recent failures before a success becomes suspicious, bounded to 1..=256.
    /// Short auth counters retain enough entries for both configured thresholds.
    pub success_after_failures: usize,
    pub port_scan_ports: usize,
    pub port_scan_window_secs: u64,
    pub http_scan_window_secs: u64,
    /// Prefix length that keys per-source state for IPv6 (R6.2).
    pub ipv6_state_prefix: u8,
    /// Cap on the prefix aggregation table; `None` falls back to `max_sources`.
    pub max_prefixes: Option<usize>,
    pub prefix_sources: usize,
    pub max_tracked_users: usize,
    pub spray_sources: usize,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            block_score: 100,
            triage_score: 40,
            base_ttl_secs: 600,
            max_ttl_secs: 86_400,
            max_blocks_per_minute: 200,
            max_sources: 65_536,
            ssh_failures: 5,
            http_scan_requests: 30,
            stuffing_users: 10,
            risk_half_life_secs: 900,
            risk_cap: 1000,
            auth_failures_ssh: None,
            auth_failures_db: None,
            auth_failures_synapcores: None,
            auth_failures_http: None,
            auth_failures_long: 20,
            auth_long_window_secs: 3600,
            success_after_failures: 3,
            port_scan_ports: 20,
            port_scan_window_secs: 300,
            http_scan_window_secs: 30,
            ipv6_state_prefix: 64,
            max_prefixes: None,
            prefix_sources: 10,
            max_tracked_users: 4096,
            spray_sources: 10,
        }
    }
}

impl PolicyConfig {
    /// The short auth-failure threshold for `service` (R7.2).
    pub fn auth_failures_for(&self, service: Service) -> usize {
        match service {
            Service::Ssh => self.auth_failures_ssh,
            Service::Db => self.auth_failures_db,
            Service::Synapcores => self.auth_failures_synapcores,
            Service::Http => self.auth_failures_http,
            _ => None,
        }
        .unwrap_or(self.ssh_failures)
    }

    pub fn validate(&self) -> std::result::Result<(), ConfigError> {
        let reject = |field: &'static str, requirement: &'static str| {
            Err(ConfigError { field, requirement })
        };
        if self.triage_score == 0 {
            return reject("triage_score", "must be at least 1");
        }
        if self.block_score < self.triage_score {
            return reject("block_score", "must be at least triage_score");
        }
        if self.base_ttl_secs == 0 {
            return reject("base_ttl_secs", "must be at least 1");
        }
        if self.max_ttl_secs < self.base_ttl_secs || self.max_ttl_secs > 86_400 {
            return reject("max_ttl_secs", "must be base_ttl_secs..=86400");
        }
        if self.max_blocks_per_minute == 0 || self.max_blocks_per_minute > 10_000 {
            return reject("max_blocks_per_minute", "must be 1..=10000");
        }
        if self.max_sources == 0 || self.max_sources > 1_000_000 {
            return reject("max_sources", "must be 1..=1000000");
        }
        if !(1..=256).contains(&self.ssh_failures) {
            return reject("ssh_failures", "must be 1..=256");
        }
        if !(1..=256).contains(&self.http_scan_requests) {
            return reject("http_scan_requests", "must be 1..=256");
        }
        if !(1..=128).contains(&self.stuffing_users) {
            return reject("stuffing_users", "must be 1..=128");
        }
        if self.risk_half_life_secs < 60 {
            return reject("risk_half_life_secs", "must be at least 60");
        }
        if self.risk_cap < self.block_score {
            return reject("risk_cap", "must be at least block_score");
        }
        for (field, value) in [
            ("auth_failures_ssh", self.auth_failures_ssh),
            ("auth_failures_db", self.auth_failures_db),
            ("auth_failures_synapcores", self.auth_failures_synapcores),
            ("auth_failures_http", self.auth_failures_http),
        ] {
            if value.is_some_and(|v| !(1..=256).contains(&v)) {
                return reject(field, "must be 1..=256 when set");
            }
        }
        if !(1..=4096).contains(&self.auth_failures_long) {
            return reject("auth_failures_long", "must be 1..=4096");
        }
        let short_thresholds = [
            self.auth_failures_for(Service::Ssh),
            self.auth_failures_for(Service::Db),
            self.auth_failures_for(Service::Synapcores),
            self.auth_failures_for(Service::Http),
            self.ssh_failures,
            10, // the fixed SMTP threshold
        ];
        if short_thresholds
            .iter()
            .any(|&short| self.auth_failures_long <= short)
        {
            return reject(
                "auth_failures_long",
                "must exceed every short auth threshold",
            );
        }
        if self.auth_long_window_secs <= 60 {
            return reject("auth_long_window_secs", "must be greater than 60");
        }
        if !(1..=256).contains(&self.success_after_failures) {
            return reject("success_after_failures", "must be 1..=256");
        }
        if !(2..=65_536).contains(&self.port_scan_ports) {
            return reject("port_scan_ports", "must be 2..=65536");
        }
        if self.port_scan_window_secs < 10 {
            return reject("port_scan_window_secs", "must be at least 10");
        }
        if self.http_scan_window_secs < 10 {
            return reject("http_scan_window_secs", "must be at least 10");
        }
        if !(48..=128).contains(&self.ipv6_state_prefix) {
            return reject("ipv6_state_prefix", "must be 48..=128");
        }
        if self
            .max_prefixes
            .is_some_and(|v| !(1..=1_000_000).contains(&v))
        {
            return reject("max_prefixes", "must be 1..=1000000 when set");
        }
        if !(2..=65_536).contains(&self.prefix_sources) {
            return reject("prefix_sources", "must be 2..=65536");
        }
        if !(1..=1_000_000).contains(&self.max_tracked_users) {
            return reject("max_tracked_users", "must be 1..=1000000");
        }
        if !(2..=65_536).contains(&self.spray_sources) {
            return reject("spray_sources", "must be 2..=65536");
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorKind {
    #[default]
    FileTail,
    Journald,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    #[default]
    Ssh,
    Nginx,
    Json,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SensorConfig {
    pub kind: SensorKind,
    pub path: Option<PathBuf>,
    pub parser: ParserKind,
    pub units: Vec<String>,
    pub from_start: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoneypotProtocol {
    #[default]
    Http,
    Banner,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HoneypotConfig {
    pub name: String,
    pub protocol: HoneypotProtocol,
    pub bind: SocketAddr,
    pub banner: String,
    pub max_connections: usize,
    pub max_connections_per_source: usize,
    pub max_new_connections_per_sec: usize,
    pub max_new_connections_per_source_per_sec: usize,
    pub max_tracked_sources: usize,
    pub read_timeout_ms: u64,
    pub max_bytes: usize,
    pub public_bind: bool,
}

impl Default for HoneypotConfig {
    fn default() -> Self {
        Self {
            name: "web-decoy".to_owned(),
            protocol: HoneypotProtocol::Http,
            bind: "127.0.0.1:8088".parse().expect("constant address"),
            banner: "SSH-2.0-OpenSSH_9.2".to_owned(),
            max_connections: 64,
            max_connections_per_source: 16,
            max_new_connections_per_sec: 2000,
            max_new_connections_per_source_per_sec: 100,
            max_tracked_sources: 4096,
            read_timeout_ms: 2000,
            max_bytes: 8192,
            public_bind: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SynapcoresConfig {
    pub socket: Option<PathBuf>,
    pub url: Option<String>,
    pub token_file: Option<PathBuf>,
    /// Explicit trust anchor for a private HTTPS backend; built-in roots are disabled.
    pub ca_file: Option<PathBuf>,
    pub triage_model: String,
    pub timeout_secs: u64,
}

impl Default for SynapcoresConfig {
    fn default() -> Self {
        Self {
            socket: None,
            url: None,
            token_file: None,
            ca_file: None,
            triage_model: "qwen2.5:7b".into(),
            timeout_secs: 120,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub score: u32,
    pub rules: Vec<String>,
    /// Decayed cumulative per-source risk at the time of the event; 0 unless
    /// the event fired at least one rule. `score` keeps its per-event meaning.
    #[serde(default)]
    pub risk: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Ignore,
    WouldBlock,
    Block,
    RateLimit,
    Notify,
    Refused,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub action: ActionKind,
    pub target: Option<IpAddr>,
    pub ttl_secs: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_id: Option<u64>,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Benign,
    Suspicious,
    Malicious,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    BruteForce,
    Scan,
    Exploit,
    Stuffing,
    C2,
    Other,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recommend {
    None,
    Extend,
    BlockSubnet,
    Notify,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub verdict: Class,
    pub confidence: f32,
    pub category: Category,
    pub recommend: Recommend,
    pub ttl_secs: Option<u32>,
    pub rationale: BoundedStr<600>,
}

impl Verdict {
    pub fn parse(json: &str) -> Result<Self> {
        if json.len() > 4096 {
            bail!("verdict too large");
        }
        let verdict: Self = serde_json::from_str(json)?;
        if !verdict.confidence.is_finite() || !(0.0..=1.0).contains(&verdict.confidence) {
            bail!("confidence out of range");
        }
        if verdict.ttl_secs.is_some_and(|ttl| ttl == 0 || ttl > 86_400) {
            bail!("verdict TTL out of range");
        }
        Ok(verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_utf8_controls_and_deserialization() {
        let value = BoundedStr::<7>::new("a\n\r\0é🦀xyz");
        assert_eq!(value.as_str(), "aé🦀");
        let value: BoundedStr<3> = serde_json::from_str("\"é🦀\"").unwrap();
        assert_eq!(value.as_str(), "é");
        for n in 0..10_000 {
            let value = BoundedStr::<64>::new(format!("{}\u{001b}\n", "🦀".repeat(n % 100)));
            assert!(value.as_str().len() <= 64);
            assert!(!value.as_str().chars().any(char::is_control));
        }
    }

    #[test]
    fn default_config_is_safe_and_unknown_fields_are_rejected() {
        let cfg: Config = toml::from_str("").unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.mode, Mode::DryRun);
        assert!(toml::from_str::<Config>("mod = 'enforce'").is_err());
        assert!(cfg.is_allowlisted("127.0.0.2".parse().unwrap()));
        assert!(cfg.is_allowlisted("::ffff:127.0.0.1".parse().unwrap()));
        assert!(cfg.is_allowlisted("::1".parse().unwrap()));
    }

    #[test]
    fn policy_validation_names_the_offending_field() {
        assert!(PolicyConfig::default().validate().is_ok());
        let cases: Vec<(PolicyConfig, &str)> = vec![
            (
                PolicyConfig {
                    triage_score: 0,
                    ..Default::default()
                },
                "triage_score",
            ),
            (
                PolicyConfig {
                    block_score: 10,
                    triage_score: 40,
                    ..Default::default()
                },
                "block_score",
            ),
            (
                PolicyConfig {
                    base_ttl_secs: 0,
                    ..Default::default()
                },
                "base_ttl_secs",
            ),
            (
                PolicyConfig {
                    max_ttl_secs: 86_401,
                    ..Default::default()
                },
                "max_ttl_secs",
            ),
            (
                PolicyConfig {
                    max_blocks_per_minute: 0,
                    ..Default::default()
                },
                "max_blocks_per_minute",
            ),
            (
                PolicyConfig {
                    max_sources: 0,
                    ..Default::default()
                },
                "max_sources",
            ),
            (
                PolicyConfig {
                    ssh_failures: 0,
                    ..Default::default()
                },
                "ssh_failures",
            ),
            (
                PolicyConfig {
                    http_scan_requests: 257,
                    ..Default::default()
                },
                "http_scan_requests",
            ),
            (
                PolicyConfig {
                    stuffing_users: 0,
                    ..Default::default()
                },
                "stuffing_users",
            ),
            (
                PolicyConfig {
                    risk_half_life_secs: 59,
                    ..Default::default()
                },
                "risk_half_life_secs",
            ),
            (
                PolicyConfig {
                    risk_cap: 99,
                    ..Default::default()
                },
                "risk_cap",
            ),
            (
                PolicyConfig {
                    auth_failures_http: Some(0),
                    ..Default::default()
                },
                "auth_failures_http",
            ),
            (
                PolicyConfig {
                    auth_failures_long: 10,
                    ..Default::default()
                },
                "auth_failures_long",
            ),
            (
                PolicyConfig {
                    auth_failures_long: 4097,
                    ..Default::default()
                },
                "auth_failures_long",
            ),
            (
                PolicyConfig {
                    auth_failures_long: usize::MAX,
                    ..Default::default()
                },
                "auth_failures_long",
            ),
            (
                PolicyConfig {
                    auth_long_window_secs: 60,
                    ..Default::default()
                },
                "auth_long_window_secs",
            ),
            (
                PolicyConfig {
                    success_after_failures: 0,
                    ..Default::default()
                },
                "success_after_failures",
            ),
            (
                PolicyConfig {
                    success_after_failures: 257,
                    ..Default::default()
                },
                "success_after_failures",
            ),
            (
                PolicyConfig {
                    success_after_failures: usize::MAX,
                    ..Default::default()
                },
                "success_after_failures",
            ),
            (
                PolicyConfig {
                    port_scan_ports: 1,
                    ..Default::default()
                },
                "port_scan_ports",
            ),
            (
                PolicyConfig {
                    port_scan_window_secs: 9,
                    ..Default::default()
                },
                "port_scan_window_secs",
            ),
            (
                PolicyConfig {
                    http_scan_window_secs: 9,
                    ..Default::default()
                },
                "http_scan_window_secs",
            ),
            (
                PolicyConfig {
                    ipv6_state_prefix: 32,
                    ..Default::default()
                },
                "ipv6_state_prefix",
            ),
            (
                PolicyConfig {
                    max_prefixes: Some(0),
                    ..Default::default()
                },
                "max_prefixes",
            ),
            (
                PolicyConfig {
                    prefix_sources: 1,
                    ..Default::default()
                },
                "prefix_sources",
            ),
            (
                PolicyConfig {
                    max_tracked_users: 0,
                    ..Default::default()
                },
                "max_tracked_users",
            ),
            (
                PolicyConfig {
                    spray_sources: 1,
                    ..Default::default()
                },
                "spray_sources",
            ),
        ];
        for (policy, field) in cases {
            let err = policy.validate().expect_err(field);
            assert!(err.to_string().contains(field), "{err}");
        }
    }

    #[test]
    fn bounded_auth_thresholds_accept_limits_and_independent_success_thresholds() {
        let maximum = PolicyConfig {
            ssh_failures: 256,
            auth_failures_ssh: Some(256),
            auth_failures_db: Some(256),
            auth_failures_synapcores: Some(256),
            auth_failures_http: Some(256),
            auth_failures_long: 4096,
            success_after_failures: 256,
            ..Default::default()
        };
        maximum.validate().unwrap();

        // A sensitive service may alert after one failure while successful
        // authentication only becomes suspicious after several failures.
        let independent = PolicyConfig {
            auth_failures_http: Some(1),
            success_after_failures: 3,
            ..Default::default()
        };
        independent.validate().unwrap();
    }

    #[test]
    fn external_honeypot_is_explicit() {
        let mut cfg = Config::default();
        let hp = HoneypotConfig {
            bind: "0.0.0.0:8088".parse().unwrap(),
            ..Default::default()
        };
        cfg.honeypots.push(hp);
        assert!(cfg.validate().is_err());
        cfg.honeypots[0].public_bind = true;
        cfg.validate().unwrap();
    }

    #[test]
    fn synapcores_transport_must_be_explicit_and_unambiguous() {
        let socket: Config =
            toml::from_str("[synapcores]\nsocket = '/run/sentinel/aidb.sock'\n").unwrap();
        socket.validate().unwrap();
        let missing: Config = toml::from_str("[synapcores]\n").unwrap();
        assert!(missing.validate().is_err());
        let both: Config =
            toml::from_str("[synapcores]\nsocket='/run/a.sock'\nurl='http://127.0.0.1:8080'\n")
                .unwrap();
        assert!(both.validate().is_err());
        for url in [
            "http://127.0.0.1:80@remote.example",
            "http://localhost:8080",
            "https://example.com/query",
            "https://example.com?token=secret",
            "file:///etc/passwd",
        ] {
            let cfg = Config {
                synapcores: Some(SynapcoresConfig {
                    url: Some(url.into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "{url}");
        }
        for url in [
            "http://127.0.0.1",
            "http://127.0.0.2:8080",
            "http://[::1]:8080",
            "https://backend.example.com",
        ] {
            let cfg = Config {
                synapcores: Some(SynapcoresConfig {
                    url: Some(url.into()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            cfg.validate().unwrap();
        }
    }

    #[test]
    fn verdict_schema_and_range_are_closed() {
        let good = r#"{"verdict":"malicious","confidence":0.9,"category":"scan","recommend":"notify","ttl_secs":600,"rationale":"evidence"}"#;
        assert!(Verdict::parse(good).is_ok());
        assert!(Verdict::parse(&good.replace("0.9", "1.1")).is_err());
        assert!(Verdict::parse(&good.replace("600", "86401")).is_err());
        assert!(Verdict::parse(&good.replace("\"rationale\"", "\"command\"")).is_err());
    }
}

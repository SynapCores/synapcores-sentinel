#![forbid(unsafe_code)]
//! Validated threat intelligence, with atomic snapshots and a last-known-good cache.
use anyhow::{bail, ensure, Context, Result};
use arc_swap::ArcSwap;
use ed25519_dalek::{Signature, VerifyingKey};
use ipnet::IpNet;
use sentinel_core::{canonical_ip, FeedConfig, FeedFormat, IntelConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const CACHE_VERSION: u32 = 1;
const ABSOLUTE_MAX_BODY: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedHit {
    pub feed: String,
    pub weight: u32,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelIndicator {
    pub network: IpNet,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct FeedStatus {
    pub name: String,
    pub status: String,
    pub entries: usize,
    pub excluded: usize,
    pub fetched_at_ms: u64,
    pub expires_at_ms: u64,
    pub sha256: String,
    pub error: Option<String>,
    pub attribution: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct IntelUpdate {
    pub generation: u64,
    pub feeds: Vec<FeedStatus>,
    pub kernel_entries: Vec<KernelIndicator>,
}

#[derive(Default)]
struct Snapshot {
    ip: HashMap<IpNet, Vec<FeedHit>>,
    prefixes_v4: Vec<u8>,
    prefixes_v6: Vec<u8>,
    domains: HashMap<String, Vec<FeedHit>>,
    kernel: Vec<KernelIndicator>,
    statuses: Vec<FeedStatus>,
    generation: u64,
}

#[derive(Clone)]
pub struct IntelHandle {
    snapshot: Arc<ArcSwap<Snapshot>>,
    allowlist: Arc<Vec<IpNet>>,
}

impl IntelHandle {
    /// A bounded number of prefix lookups, without locks or any network operation.
    pub fn match_ip(&self, ip: IpAddr, now_ms: u64) -> Option<FeedHit> {
        let ip = canonical_ip(ip);
        if sentinel_core::is_allowlisted(ip, &self.allowlist) {
            return None;
        }
        let snapshot = self.snapshot.load();
        let prefixes = if ip.is_ipv4() {
            &snapshot.prefixes_v4
        } else {
            &snapshot.prefixes_v6
        };
        let mut best: Option<FeedHit> = None;
        for prefix in prefixes {
            let Ok(network) = IpNet::new(ip, *prefix) else {
                continue;
            };
            if let Some(hits) = snapshot.ip.get(&network.trunc()) {
                for hit in hits.iter().filter(|hit| hit.expires_at_ms > now_ms) {
                    if best.as_ref().is_none_or(|old| hit.weight > old.weight) {
                        best = Some(hit.clone());
                    }
                }
            }
        }
        best
    }

    pub fn match_domain(&self, name: &str, now_ms: u64) -> Option<FeedHit> {
        let name = normalized_domain(name).ok()?;
        self.snapshot
            .load()
            .domains
            .get(&name)?
            .iter()
            .filter(|hit| hit.expires_at_ms > now_ms)
            .max_by_key(|hit| hit.weight)
            .cloned()
    }

    pub fn generation(&self) -> u64 {
        self.snapshot.load().generation
    }
    pub fn statuses(&self) -> Vec<FeedStatus> {
        self.snapshot.load().statuses.clone()
    }
    pub fn kernel_entries(&self, now_ms: u64) -> Vec<KernelIndicator> {
        self.snapshot
            .load()
            .kernel
            .iter()
            .filter(|entry| entry.expires_at_ms > now_ms)
            .cloned()
            .collect()
    }
}

#[derive(Debug)]
pub struct ParsedFeed {
    pub networks: Vec<IpNet>,
    pub domains: Vec<String>,
    pub excluded: usize,
    pub attribution: Option<String>,
}

fn normalized_network(network: IpNet) -> Result<IpNet> {
    match network {
        IpNet::V6(v6) if v6.addr().to_ipv4_mapped().is_some() => {
            ensure!(v6.prefix_len() >= 96, "ambiguous mapped IPv6 prefix");
            Ok(IpNet::new(
                IpAddr::V4(v6.addr().to_ipv4_mapped().context("mapped address")?),
                v6.prefix_len() - 96,
            )?
            .trunc())
        }
        value => Ok(value.trunc()),
    }
}

fn intersects(a: &IpNet, b: &IpNet) -> bool {
    let Ok(a) = normalized_network(*a) else {
        return true;
    };
    let Ok(b) = normalized_network(*b) else {
        return true;
    };
    a.contains(&b.addr()) || b.contains(&a.addr())
}

fn excluded(network: &IpNet, config: &FeedConfig, allowlist: &[IpNet]) -> bool {
    let too_wide = match network {
        IpNet::V4(v) => v.prefix_len() < config.min_ipv4_prefix,
        IpNet::V6(v) => v.prefix_len() < config.min_ipv6_prefix,
    };
    if too_wide || allowlist.iter().any(|net| intersects(net, network)) {
        return true;
    }
    // Never publish feeds for local-use, multicast, loopback, unspecified or link-local space.
    const RESERVED: [&str; 12] = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/3",
        "::/128",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
        "ff00::/8",
    ];
    RESERVED
        .iter()
        .any(|text| intersects(network, &text.parse().expect("constant network")))
}

fn normalized_domain(text: &str) -> Result<String> {
    let value = text.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        (1..=253).contains(&value.len()) && value.contains('.'),
        "invalid domain length/name"
    );
    ensure!(
        value.split('.').all(|label| !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "invalid domain label"
    );
    Ok(value)
}

pub fn parse_feed(config: &FeedConfig, bytes: &[u8], allowlist: &[IpNet]) -> Result<ParsedFeed> {
    ensure!(
        bytes.len() <= config.max_bytes.min(ABSOLUTE_MAX_BODY),
        "feed exceeds byte cap"
    );
    let text = std::str::from_utf8(bytes).context("feed must be UTF-8")?;
    let mut networks = BTreeSet::new();
    let mut domains = BTreeSet::new();
    let mut excluded_count = 0;
    let mut attribution = None;
    let mut input_entries = 0;
    for line in text.lines() {
        ensure!(line.len() <= 4096, "feed line exceeds bound");
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let value = match config.format {
            FeedFormat::SpamhausJson => {
                let row: serde_json::Value =
                    serde_json::from_str(line).context("invalid Spamhaus JSONL")?;
                if let Some(network) = row.get("cidr").and_then(|v| v.as_str()) {
                    network.to_owned()
                } else if row.get("type").is_some() || row.get("copyright").is_some() {
                    if let Some(credit) = row.get("copyright").and_then(|v| v.as_str()) {
                        attribution =
                            Some(sentinel_core::BoundedStr::<600>::new(credit).to_string());
                    }
                    continue;
                } else {
                    bail!("unexpected Spamhaus row");
                }
            }
            FeedFormat::IpText => line
                .split(['#', ';'])
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned(),
            FeedFormat::DomainText => {
                let name = normalized_domain(line)?;
                domains.insert(name);
                input_entries += 1;
                ensure!(
                    input_entries <= config.max_entries,
                    "feed exceeds entry cap"
                );
                continue;
            }
        };
        input_entries += 1;
        ensure!(
            input_entries <= config.max_entries,
            "feed exceeds entry cap"
        );
        let network = if value.contains('/') {
            value.parse::<IpNet>().context("invalid feed CIDR")?
        } else {
            let ip: IpAddr = value.parse().context("invalid feed IP")?;
            IpNet::from(canonical_ip(ip))
        };
        let network = normalized_network(network)?;
        if excluded(&network, config, allowlist) {
            excluded_count += 1;
        } else {
            networks.insert(network);
        }
    }
    ensure!(
        networks.len() + domains.len() >= config.min_entries,
        "feed below minimum accepted entry count"
    );
    Ok(ParsedFeed {
        networks: networks.into_iter().collect(),
        domains: domains.into_iter().collect(),
        excluded: excluded_count,
        attribution,
    })
}

fn config_fingerprint(config: &FeedConfig) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(config)?)))
}

pub fn verify_artifact(
    config: &FeedConfig,
    body: &[u8],
    signature: Option<&str>,
) -> Result<String> {
    let digest = hex::encode(Sha256::digest(body));
    if let Some(expected) = &config.sha256 {
        ensure!(
            digest.eq_ignore_ascii_case(expected),
            "pinned feed digest mismatch"
        );
    }
    match (&config.public_key, &config.signature_url, signature) {
        (None, None, None) => {}
        (Some(public), Some(_), Some(signature)) => {
            let key: [u8; 32] = hex::decode(public)
                .context("invalid feed public key")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("feed key must have 32 bytes"))?;
            let signature = Signature::from_slice(
                &hex::decode(signature.trim()).context("invalid signature hex")?,
            )
            .context("invalid signature size")?;
            VerifyingKey::from_bytes(&key)?
                .verify_strict(body, &signature)
                .context("feed signature verification failed")?;
        }
        _ => bail!("feed signature requires public key, signature URL and detached hex signature"),
    }
    Ok(digest)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedFeed {
    version: u32,
    config_fingerprint: String,
    fetched_at_ms: u64,
    expires_at_ms: u64,
    etag: Option<String>,
    last_modified: Option<String>,
    body_hex: String,
    signature_hex: Option<String>,
    sha256: String,
}

struct FeedState {
    config: FeedConfig,
    cache: Option<CachedFeed>,
    parsed: Option<ParsedFeed>,
    last_attempt_ms: u64,
    status: String,
    error: Option<String>,
}

pub struct IntelWorker {
    config: IntelConfig,
    directory: PathBuf,
    allowlist: Vec<IpNet>,
    feeds: Vec<FeedState>,
    client: reqwest::Client,
    handle: IntelHandle,
    generation: AtomicU64,
    next_expiry_ms: AtomicU64,
}

fn private_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("cache parent")?;
    fs::create_dir_all(parent)?;
    ensure!(
        !fs::symlink_metadata(parent)?.file_type().is_symlink(),
        "feed cache directory must not be a symlink"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let temp = path.with_extension("tmp");
    for p in [path, &temp] {
        if let Ok(meta) = fs::symlink_metadata(p) {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink(),
                "cache path must be a regular non-symlink file"
            );
        }
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

async fn private_write_async(path: PathBuf, bytes: Vec<u8>) -> Result<()> {
    tokio::task::spawn_blocking(move || private_write(&path, &bytes))
        .await
        .context("feed cache writer task failed")?
}

fn cache_path(directory: &Path, name: &str) -> PathBuf {
    directory.join(format!(
        "{}.json",
        hex::encode(Sha256::digest(name.as_bytes()))
    ))
}

impl IntelWorker {
    pub fn open(
        config: &IntelConfig,
        allowlist: &[IpNet],
        state_dir: &Path,
    ) -> Result<(IntelHandle, Self)> {
        validate_config(config)?;
        let handle = IntelHandle {
            snapshot: Arc::new(ArcSwap::from_pointee(Snapshot::default())),
            allowlist: Arc::new(allowlist.to_vec()),
        };
        let directory = state_dir.join("intel");
        let mut feeds = Vec::new();
        let mut loaded_entries = 0;
        for feed in &config.feeds {
            let loaded = (|| -> Result<Option<(CachedFeed, ParsedFeed)>> {
                let path = cache_path(&directory, &feed.name);
                if !path.exists() {
                    return Ok(None);
                }
                let metadata = fs::symlink_metadata(&path)?;
                ensure!(
                    metadata.is_file() && !metadata.file_type().is_symlink(),
                    "feed cache is not a regular file"
                );
                let file = File::open(path)?;
                let mut bytes = Vec::new();
                file.take((feed.max_bytes * 2 + 8193) as u64)
                    .read_to_end(&mut bytes)?;
                ensure!(
                    bytes.len() <= feed.max_bytes * 2 + 8192,
                    "oversized feed cache"
                );
                let cached: CachedFeed = serde_json::from_slice(&bytes)?;
                ensure!(
                    cached.version == CACHE_VERSION
                        && cached.config_fingerprint == config_fingerprint(feed)?,
                    "feed cache configuration changed"
                );
                ensure!(
                    cached.expires_at_ms
                        == cached
                            .fetched_at_ms
                            .saturating_add(feed.ttl_secs.saturating_mul(1000))
                        && cached.fetched_at_ms <= sentinel_core::unix_ms().saturating_add(300_000),
                    "invalid feed cache deadline"
                );
                let body = hex::decode(&cached.body_hex)?;
                ensure!(
                    verify_artifact(feed, &body, cached.signature_hex.as_deref())? == cached.sha256,
                    "feed cache checksum mismatch"
                );
                let parsed = parse_feed(feed, &body, allowlist)?;
                Ok(Some((cached, parsed)))
            })();
            let (cache, parsed, mut error) = match loaded {
                Ok(Some((c, p)))
                    if loaded_entries + p.networks.len() + p.domains.len()
                        <= config.max_total_entries =>
                {
                    loaded_entries += p.networks.len() + p.domains.len();
                    (Some(c), Some(p), None)
                }
                Ok(Some(_)) => (
                    None,
                    None,
                    Some("cached feeds exceed merged entry cap".into()),
                ),
                Ok(None) => (None, None, None),
                Err(e) => (None, None, Some(e.to_string())),
            };
            let attempt_path = cache_path(&directory, &feed.name).with_extension("attempt");
            let last_attempt = if attempt_path.exists() {
                let meta = fs::symlink_metadata(&attempt_path)?;
                ensure!(
                    meta.is_file() && !meta.file_type().is_symlink() && meta.len() <= 32,
                    "invalid feed attempt state"
                );
                fs::read_to_string(&attempt_path)?
                    .trim()
                    .parse::<u64>()
                    .context("invalid feed attempt timestamp")?
            } else {
                0
            };
            let last_attempt_ms = last_attempt.max(cache.as_ref().map_or(0, |c| c.fetched_at_ms));
            let status = if !config.enabled {
                "disabled"
            } else if last_attempt > cache.as_ref().map_or(0, |c| c.fetched_at_ms) {
                if error.is_none() {
                    error=Some("previous attempt produced no usable cache; next refresh follows the configured publisher interval".into());
                }
                "waiting_after_failed_attempt"
            } else {
                "startup"
            };
            feeds.push(FeedState {
                config: feed.clone(),
                cache,
                parsed,
                last_attempt_ms,
                status: status.into(),
                error,
            });
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
            .user_agent("sentineld/0.2 threat-intel; Spamhaus Project DROP attribution retained")
            .build()?;
        let worker = Self {
            config: config.clone(),
            directory,
            allowlist: allowlist.to_vec(),
            feeds,
            client,
            handle: handle.clone(),
            generation: AtomicU64::new(0),
            next_expiry_ms: AtomicU64::new(u64::MAX),
        };
        worker.publish(sentinel_core::unix_ms());
        Ok((handle, worker))
    }

    fn publish(&self, now_ms: u64) -> IntelUpdate {
        let mut snapshot = Snapshot::default();
        let mut v4 = BTreeSet::new();
        let mut v6 = BTreeSet::new();
        let mut kernel = HashMap::<IpNet, u64>::new();
        for state in &self.feeds {
            let entries = state
                .parsed
                .as_ref()
                .map_or(0, |p| p.networks.len() + p.domains.len());
            let cache = state.cache.as_ref();
            snapshot.statuses.push(FeedStatus {
                name: state.config.name.clone(),
                status: state.status.clone(),
                entries,
                excluded: state.parsed.as_ref().map_or(0, |p| p.excluded),
                fetched_at_ms: cache.map_or(0, |c| c.fetched_at_ms),
                expires_at_ms: cache.map_or(0, |c| c.expires_at_ms),
                sha256: cache.map_or_else(String::new, |c| c.sha256.clone()),
                error: state.error.clone(),
                attribution: state.parsed.as_ref().and_then(|p| p.attribution.clone()),
            });
            if !self.config.enabled {
                continue;
            }
            let Some(cache) = cache.filter(|c| c.expires_at_ms > now_ms) else {
                continue;
            };
            let Some(parsed) = &state.parsed else {
                continue;
            };
            let hit = FeedHit {
                feed: state.config.name.clone(),
                weight: state.config.weight,
                expires_at_ms: cache.expires_at_ms,
            };
            for network in &parsed.networks {
                snapshot.ip.entry(*network).or_default().push(hit.clone());
                match network {
                    IpNet::V4(v) => {
                        v4.insert(v.prefix_len());
                    }
                    IpNet::V6(v) => {
                        v6.insert(v.prefix_len());
                    }
                }
                if state.config.kernel {
                    kernel
                        .entry(*network)
                        .and_modify(|expiry| *expiry = (*expiry).max(cache.expires_at_ms))
                        .or_insert(cache.expires_at_ms);
                }
            }
            for name in &parsed.domains {
                snapshot
                    .domains
                    .entry(name.clone())
                    .or_default()
                    .push(hit.clone());
            }
        }
        snapshot.prefixes_v4 = v4.into_iter().rev().collect();
        snapshot.prefixes_v6 = v6.into_iter().rev().collect();
        snapshot.kernel = kernel
            .into_iter()
            .map(|(network, expires_at_ms)| KernelIndicator {
                network,
                expires_at_ms,
            })
            .collect();
        snapshot.kernel.sort_by_key(|entry| entry.network);
        snapshot.generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        self.next_expiry_ms.store(
            self.feeds
                .iter()
                .filter_map(|state| state.cache.as_ref().map(|cache| cache.expires_at_ms))
                .filter(|expiry| *expiry > now_ms)
                .min()
                .unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        let update = IntelUpdate {
            generation: snapshot.generation,
            feeds: snapshot.statuses.clone(),
            kernel_entries: snapshot.kernel.clone(),
        };
        self.handle.snapshot.store(Arc::new(snapshot));
        update
    }

    /// One bounded refresh pass; exposed to deterministic tests and operator refresh commands.
    pub async fn refresh_due(&mut self, now_ms: u64) -> Result<IntelUpdate> {
        for index in 0..self.feeds.len() {
            if !self.config.enabled {
                break;
            }
            let due = self.feeds[index].last_attempt_ms == 0
                || now_ms.saturating_sub(self.feeds[index].last_attempt_ms)
                    >= self.feeds[index].config.interval_secs.saturating_mul(1000);
            if !due {
                continue;
            }
            self.feeds[index].last_attempt_ms = now_ms;
            let attempt_path = cache_path(&self.directory, &self.feeds[index].config.name)
                .with_extension("attempt");
            if let Err(error) =
                private_write_async(attempt_path, now_ms.to_string().into_bytes()).await
            {
                self.feeds[index].status = "cache_unavailable_last_good_retained".into();
                self.feeds[index].error = Some(error.to_string().chars().take(300).collect());
                continue;
            }
            let result = self.fetch(index, now_ms).await;
            match result {
                Ok(()) => {
                    self.feeds[index].error = None;
                }
                Err(error) => {
                    self.feeds[index].status = "rejected_last_good_retained".into();
                    self.feeds[index].error = Some(error.to_string().chars().take(300).collect());
                }
            }
        }
        Ok(self.publish(now_ms))
    }

    async fn fetch(&mut self, index: usize, now_ms: u64) -> Result<()> {
        let state = &self.feeds[index];
        let config = &state.config;
        let mut request = self.client.get(&config.url);
        if let Some(cache) = &state.cache {
            if let Some(etag) = &cache.etag {
                request = request.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            if let Some(modified) = &cache.last_modified {
                request = request.header(reqwest::header::IF_MODIFIED_SINCE, modified);
            }
        }
        let mut response = request.send().await.map_err(reqwest::Error::without_url)?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            let mut cached = state.cache.clone().context("304 without last-good feed")?;
            cached.fetched_at_ms = now_ms;
            cached.expires_at_ms = now_ms.saturating_add(config.ttl_secs.saturating_mul(1000));
            let path = cache_path(&self.directory, &config.name);
            private_write_async(path, serde_json::to_vec(&cached)?).await?;
            self.feeds[index].cache = Some(cached);
            self.feeds[index].status = "not_modified".into();
            return Ok(());
        }
        ensure!(
            response.status().is_success(),
            "feed HTTP status {}",
            response.status().as_u16()
        );
        ensure!(
            !response
                .content_length()
                .is_some_and(|n| n > config.max_bytes as u64),
            "feed content length exceeds cap"
        );
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .filter(|v| v.len() <= 1024 && !v.chars().any(char::is_control))
                .map(str::to_owned)
        };
        let etag = header(reqwest::header::ETAG);
        let last_modified = header(reqwest::header::LAST_MODIFIED);
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            ensure!(
                body.len() + chunk.len() <= config.max_bytes,
                "feed download exceeds cap"
            );
            body.extend_from_slice(&chunk);
        }
        let signature = if let Some(url) = &config.signature_url {
            let mut response = self
                .client
                .get(url)
                .send()
                .await
                .map_err(reqwest::Error::without_url)?
                .error_for_status()
                .map_err(reqwest::Error::without_url)?;
            let mut bytes = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(reqwest::Error::without_url)?
            {
                ensure!(
                    bytes.len() + chunk.len() <= 512,
                    "feed signature response exceeds cap"
                );
                bytes.extend_from_slice(&chunk);
            }
            Some(String::from_utf8(bytes)?.trim().to_owned())
        } else {
            None
        };
        let previous = state
            .parsed
            .as_ref()
            .map(|p| (p.networks.clone(), p.domains.clone()));
        let parse_config = config.clone();
        let parse_allowlist = self.allowlist.clone();
        let parse_signature = signature.clone();
        let (sha256, parsed, body_hex) = tokio::task::spawn_blocking(move || -> Result<_> {
            let sha256 = verify_artifact(&parse_config, &body, parse_signature.as_deref())?;
            let parsed = parse_feed(&parse_config, &body, &parse_allowlist)?;
            if let Some((networks, domains)) = previous {
                let old: BTreeSet<String> = networks
                    .iter()
                    .map(ToString::to_string)
                    .chain(domains)
                    .collect();
                let new: BTreeSet<String> = parsed
                    .networks
                    .iter()
                    .map(ToString::to_string)
                    .chain(parsed.domains.iter().cloned())
                    .collect();
                let removed = old.difference(&new).count();
                let added = new.difference(&old).count();
                let changed = removed.max(added) as f64 / old.len().max(1) as f64;
                ensure!(
                    changed <= parse_config.max_change_ratio,
                    "feed change ratio exceeds configured sanity cap"
                );
            }
            Ok((sha256, parsed, hex::encode(body)))
        })
        .await
        .context("feed parser task failed")??;
        let others: usize = self
            .feeds
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index)
            .map(|(_, f)| {
                f.parsed
                    .as_ref()
                    .map_or(0, |p| p.networks.len() + p.domains.len())
            })
            .sum();
        ensure!(
            others + parsed.networks.len() + parsed.domains.len() <= self.config.max_total_entries,
            "merged feed entry cap exceeded"
        );
        let cached = CachedFeed {
            version: CACHE_VERSION,
            config_fingerprint: config_fingerprint(config)?,
            fetched_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(config.ttl_secs.saturating_mul(1000)),
            etag,
            last_modified,
            body_hex,
            signature_hex: signature,
            sha256,
        };
        let path = cache_path(&self.directory, &config.name);
        private_write_async(path, serde_json::to_vec(&cached)?).await?;
        self.feeds[index].cache = Some(cached);
        self.feeds[index].parsed = Some(parsed);
        self.feeds[index].status = "updated".into();
        Ok(())
    }

    pub async fn run(
        mut self,
        updates: mpsc::Sender<IntelUpdate>,
        shutdown: CancellationToken,
    ) -> Result<()> {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let mut pending = Some(self.publish(sentinel_core::unix_ms()));
        loop {
            tokio::select! {_=shutdown.cancelled()=>return Ok(()),_=interval.tick()=>{}}
            let now = sentinel_core::unix_ms();
            let due = self.config.enabled
                && (now >= self.next_expiry_ms.load(Ordering::Relaxed)
                    || self.feeds.iter().any(|feed| {
                        feed.last_attempt_ms == 0
                            || now.saturating_sub(feed.last_attempt_ms)
                                >= feed.config.interval_secs.saturating_mul(1000)
                    }));
            if due {
                pending = Some(
                    tokio::select! {_=shutdown.cancelled()=>return Ok(()),result=self.refresh_due(now)=>result?},
                );
            }
            // Retain the latest control update until delivered; a busy audit path
            // cannot permanently lose a kernel-set refresh.
            if let Some(update) = pending.take() {
                match updates.try_send(update) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(update)) => pending = Some(update),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        bail!("intel update receiver closed")
                    }
                }
            }
        }
    }
}

fn validate_url(value: &str, allow_loopback_http: bool) -> Result<()> {
    let url = reqwest::Url::parse(value)?;
    ensure!(
        url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
        "feed URL credentials/fragment forbidden"
    );
    let loopback = url
        .host_str()
        .and_then(|s| s.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    ensure!(
        url.scheme() == "https" || (allow_loopback_http && url.scheme() == "http" && loopback),
        "feed URL requires HTTPS; literal loopback HTTP is an explicit test option"
    );
    Ok(())
}

pub fn validate_config(config: &IntelConfig) -> Result<()> {
    ensure!(
        config.feeds.len() <= 32 && (1..=1_000_000).contains(&config.max_total_entries),
        "invalid feed/merged caps"
    );
    let mut names = BTreeSet::new();
    for feed in &config.feeds {
        ensure!(
            !feed.name.is_empty()
                && feed.name.len() <= 64
                && feed
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                && names.insert(&feed.name),
            "invalid or duplicate feed name"
        );
        validate_url(&feed.url, config.allow_loopback_http)?;
        ensure!(
            (60..=604800).contains(&feed.interval_secs)
                && feed.ttl_secs >= feed.interval_secs
                && feed.ttl_secs <= 604800,
            "feed interval/TTL outside bounds"
        );
        if reqwest::Url::parse(&feed.url)?
            .host_str()
            .is_some_and(|h| h == "spamhaus.org" || h.ends_with(".spamhaus.org"))
        {
            ensure!(
                feed.interval_secs >= 86400,
                "Spamhaus product updates are limited to once per day"
            );
        }
        ensure!(
            (128..=ABSOLUTE_MAX_BODY).contains(&feed.max_bytes)
                && feed.max_entries > 0
                && feed.max_entries <= config.max_total_entries
                && feed.min_entries <= feed.max_entries,
            "invalid feed size/entry bounds"
        );
        ensure!(
            feed.max_change_ratio.is_finite() && (0.0..=10.0).contains(&feed.max_change_ratio),
            "invalid feed change ratio"
        );
        ensure!(
            (1..=32).contains(&feed.min_ipv4_prefix)
                && (1..=128).contains(&feed.min_ipv6_prefix)
                && (1..=100).contains(&feed.weight),
            "invalid feed prefix/weight caps"
        );
        ensure!(
            feed.signature_url.is_some() == feed.public_key.is_some(),
            "feed signature URL and key must be paired"
        );
        if let Some(url) = &feed.signature_url {
            validate_url(url, config.allow_loopback_http)?;
        }
        if let Some(key) = &feed.public_key {
            ensure!(
                hex::decode(key).is_ok_and(|bytes| bytes.len() == 32),
                "invalid Ed25519 public key"
            );
        }
        if let Some(hash) = &feed.sha256 {
            ensure!(
                hex::decode(hash).is_ok_and(|bytes| bytes.len() == 32),
                "invalid feed SHA-256"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn feed() -> FeedConfig {
        FeedConfig {
            name: "test".into(),
            url: "https://example.test/ips".into(),
            format: FeedFormat::IpText,
            ..Default::default()
        }
    }

    #[test]
    fn protected_overlaps_reserved_and_broad_networks_never_publish() {
        let config = feed();
        let body=b"192.0.2.0/24\n198.51.100.9\n127.1.2.3\n10.4.5.6\n0.0.0.0/0\n::ffff:127.0.0.1\n203.0.113.99\n";
        let parsed = parse_feed(
            &config,
            body,
            &[
                "192.0.2.10/32".parse().unwrap(),
                "::ffff:203.0.113.99/128".parse().unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(
            parsed.networks,
            vec!["198.51.100.9/32".parse::<IpNet>().unwrap()]
        );
        assert_eq!(parsed.excluded, 6);
        assert!(parse_feed(&config, b"127.0.0.1\n", &[]).is_err());
        assert!(parse_feed(&config, b"198.51.100.1\n<script>bad</script>", &[]).is_err());
    }

    #[test]
    fn spamhaus_metadata_domains_and_string_bounds_are_strict() {
        let config = FeedConfig {
            format: FeedFormat::SpamhausJson,
            ..feed()
        };
        let data=b"{\"cidr\":\"198.51.100.0/24\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\",\"timestamp\":1764547200,\"copyright\":\"The Spamhaus Project\"}\n";
        let parsed = parse_feed(&config, data, &[]).unwrap();
        assert_eq!(parsed.networks.len(), 1);
        assert_eq!(parsed.attribution.as_deref(), Some("The Spamhaus Project"));
        let domains = FeedConfig {
            format: FeedFormat::DomainText,
            kernel: false,
            ..feed()
        };
        assert_eq!(
            parse_feed(&domains, b"Bad.Example.\nbad.example\n", &[])
                .unwrap()
                .domains,
            vec!["bad.example"]
        );
        for invalid in [
            "https://bad.example/path",
            "bad..example",
            "-bad.example",
            "bad.example/",
            "bad.example;delete",
            &"a".repeat(4097),
        ] {
            assert!(parse_feed(&domains, invalid.as_bytes(), &[]).is_err());
        }
    }

    #[test]
    fn signatures_and_pins_are_authenticated_before_parsing() {
        let body = b"198.51.100.1\n";
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signature = key.sign(body);
        let mut config = FeedConfig {
            public_key: Some(hex::encode(key.verifying_key().as_bytes())),
            signature_url: Some("https://example.test/ips.sig".into()),
            ..feed()
        };
        assert!(verify_artifact(&config, body, Some(&hex::encode(signature.to_bytes()))).is_ok());
        assert!(verify_artifact(
            &config,
            b"198.51.100.2\n",
            Some(&hex::encode(signature.to_bytes()))
        )
        .is_err());
        assert!(verify_artifact(&config, body, None).is_err());
        config.sha256 = Some("0".repeat(64));
        assert!(verify_artifact(&config, body, Some(&hex::encode(signature.to_bytes()))).is_err());
    }

    #[test]
    fn transport_credentials_limits_and_feed_frequency_are_validated() {
        let mut config = IntelConfig {
            enabled: true,
            feeds: vec![feed()],
            ..Default::default()
        };
        validate_config(&config).unwrap();
        config.feeds[0].url = "http://example.test/ips".into();
        assert!(validate_config(&config).is_err());
        config.feeds[0].url = "http://127.0.0.1:1234/ips".into();
        assert!(validate_config(&config).is_err());
        config.allow_loopback_http = true;
        validate_config(&config).unwrap();
        config.feeds[0].url = "https://user:secret@example.test/ips".into();
        assert!(validate_config(&config).is_err());
        config.feeds[0].url = "https://www.spamhaus.org/drop/drop_v4.json".into();
        config.feeds[0].interval_secs = 3600;
        assert!(validate_config(&config).is_err());
    }

    async fn mock(listener: TcpListener, responses: Vec<(u16, &'static str)>) -> Vec<String> {
        let mut requests = Vec::new();
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            loop {
                let mut bytes = [0u8; 2048];
                let n = stream.read(&mut bytes).await.unwrap();
                assert!(n > 0);
                raw.extend_from_slice(&bytes[..n]);
                assert!(raw.len() <= 8192);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            requests.push(String::from_utf8(raw).unwrap());
            let response=format!("HTTP/1.1 {status} test\r\nContent-Length: {}\r\nETag: \"revision-1\"\r\nConnection: close\r\n\r\n{body}",body.len());
            stream.write_all(response.as_bytes()).await.unwrap();
        }
        requests
    }

    #[tokio::test]
    async fn poisoned_update_preserves_last_good_and_304_cache_survives_restart() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(mock(
            listener,
            vec![
                (200, "198.51.100.1\n"),
                (200, "<html>poison</html>\n"),
                (304, ""),
            ],
        ));
        let config = IntelConfig {
            enabled: true,
            allow_loopback_http: true,
            feeds: vec![FeedConfig {
                url: format!("http://{address}/ips"),
                interval_secs: 60,
                ttl_secs: 120,
                ..feed()
            }],
            ..Default::default()
        };
        let directory = tempfile::tempdir().unwrap();
        let (handle, mut worker) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        let now = sentinel_core::unix_ms();
        worker.refresh_due(now).await.unwrap();
        assert!(handle
            .match_ip("198.51.100.1".parse().unwrap(), now)
            .is_some());
        worker.refresh_due(now + 60_001).await.unwrap();
        assert!(handle
            .match_ip("198.51.100.1".parse().unwrap(), now + 60_001)
            .is_some());
        assert_eq!(handle.statuses()[0].status, "rejected_last_good_retained");
        worker.refresh_due(now + 120_002).await.unwrap();
        assert_eq!(handle.statuses()[0].status, "not_modified");
        assert!(handle
            .match_ip("198.51.100.1".parse().unwrap(), now + 120_002)
            .is_some());
        drop(worker);
        let (loaded, _) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        assert!(loaded
            .match_ip("198.51.100.1".parse().unwrap(), now + 120_003)
            .is_some());
        assert!(loaded
            .match_ip("198.51.100.1".parse().unwrap(), now + 240_003)
            .is_none());
        let requests = server.await.unwrap();
        assert!(requests[1]
            .to_ascii_lowercase()
            .contains("if-none-match: \"revision-1\""));
        assert!(requests[2]
            .to_ascii_lowercase()
            .contains("if-none-match: \"revision-1\""));
    }

    #[tokio::test]
    async fn mass_feed_replacement_is_rejected_and_cache_tampering_does_not_load() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(mock(
            listener,
            vec![
                (200, "198.51.100.1\n198.51.100.2\n"),
                (200, "203.0.113.1\n203.0.113.2\n"),
            ],
        ));
        let config = IntelConfig {
            enabled: true,
            allow_loopback_http: true,
            feeds: vec![FeedConfig {
                url: format!("http://{address}/ips"),
                interval_secs: 60,
                ttl_secs: 120,
                max_change_ratio: 0.25,
                ..feed()
            }],
            ..Default::default()
        };
        let directory = tempfile::tempdir().unwrap();
        let (handle, mut worker) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        let now = sentinel_core::unix_ms();
        worker.refresh_due(now).await.unwrap();
        worker.refresh_due(now + 60_001).await.unwrap();
        assert!(handle
            .match_ip("198.51.100.1".parse().unwrap(), now + 60_001)
            .is_some());
        assert!(handle
            .match_ip("203.0.113.1".parse().unwrap(), now + 60_001)
            .is_none());
        let path = cache_path(&directory.path().join("intel"), "test");
        let mut cache: CachedFeed = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        cache.body_hex = hex::encode(b"203.0.113.1\n");
        fs::write(path, serde_json::to_vec(&cache).unwrap()).unwrap();
        let (loaded, _) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        assert!(loaded
            .match_ip("198.51.100.1".parse().unwrap(), now)
            .is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn failed_attempt_schedule_survives_restart_without_retrying_early() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(mock(listener, vec![(200, "not-an-address\n")]));
        let config = IntelConfig {
            enabled: true,
            allow_loopback_http: true,
            feeds: vec![FeedConfig {
                url: format!("http://{address}/ips"),
                interval_secs: 60,
                ttl_secs: 120,
                ..feed()
            }],
            ..Default::default()
        };
        let directory = tempfile::tempdir().unwrap();
        let (_, mut worker) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        let now = sentinel_core::unix_ms();
        worker.refresh_due(now).await.unwrap();
        drop(worker);
        assert_eq!(server.await.unwrap().len(), 1);
        let (handle, mut worker) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        assert_eq!(handle.statuses()[0].status, "waiting_after_failed_attempt");
        worker.refresh_due(now + 1).await.unwrap();
        assert_eq!(worker.feeds[0].last_attempt_ms, now);
    }

    #[test]
    fn disabled_cache_cannot_match_and_forged_expiry_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let config = IntelConfig {
            enabled: true,
            feeds: vec![feed()],
            ..Default::default()
        };
        let now = sentinel_core::unix_ms();
        let bytes = b"198.51.100.1\n";
        let mut cached = CachedFeed {
            version: 1,
            config_fingerprint: config_fingerprint(&config.feeds[0]).unwrap(),
            fetched_at_ms: now,
            expires_at_ms: now + config.feeds[0].ttl_secs * 1000,
            etag: None,
            last_modified: None,
            body_hex: hex::encode(bytes),
            signature_hex: None,
            sha256: verify_artifact(&config.feeds[0], bytes, None).unwrap(),
        };
        let path = cache_path(&directory.path().join("intel"), "test");
        private_write(&path, &serde_json::to_vec(&cached).unwrap()).unwrap();
        let (enabled, _) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        assert!(enabled
            .match_ip("198.51.100.1".parse().unwrap(), now)
            .is_some());
        let disabled = IntelConfig {
            enabled: false,
            ..config.clone()
        };
        let (disabled, _) = IntelWorker::open(&disabled, &[], directory.path()).unwrap();
        assert!(disabled
            .match_ip("198.51.100.1".parse().unwrap(), now)
            .is_none());
        assert!(disabled.kernel_entries(now).is_empty());
        cached.expires_at_ms += 60_000;
        private_write(&path, &serde_json::to_vec(&cached).unwrap()).unwrap();
        let (forged, _) = IntelWorker::open(&config, &[], directory.path()).unwrap();
        assert!(forged
            .match_ip("198.51.100.1".parse().unwrap(), now)
            .is_none());
        assert!(forged.statuses()[0].error.is_some());
    }
}

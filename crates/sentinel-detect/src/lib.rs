#![forbid(unsafe_code)]

use regex::RegexSet;
use sentinel_core::{
    canonical_ip, contains_ip, is_allowlisted, ActionKind, Config, Decision, Event, EventKind,
    Finding, Mode, PolicyConfig, Service,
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
}

const RISK_RULES: usize = 7;

impl RiskRule {
    fn contribution_window_secs(self, policy: &PolicyConfig) -> u64 {
        let _ = policy;
        match self {
            RiskRule::HoneypotTouch | RiskRule::AuthShort => 60,
            RiskRule::SmtpAuthFail | RiskRule::CredStuffing => 300,
            RiskRule::HttpScan => 30,
            RiskRule::PortScan => 10,
            RiskRule::Signature => 0,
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
    users: HashMap<String, u64>,
    http_errors: VecDeque<u64>,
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

pub struct Detector {
    config: Config,
    exploit: RegexSet,
    sources: HashMap<IpAddr, SourceWindow>,
    /// Recency index over `sources`, so eviction and garbage collection never
    /// scan the whole table (I8).
    by_last_seen: BTreeSet<(u64, IpAddr)>,
    last_gc: u64,
}

impl Detector {
    pub fn new(config: &Config) -> Self {
        Self {
            config: config.clone(),
            // Anchors cover path components; query strings are never inspected or retained.
            exploit: RegexSet::new([
                r"(?i)(?:^|/)(?:\.env|\.git(?:/|$)|wp-config\.php|phpmyadmin(?:/|$))",
                r"(?i)(?:\.\./|%2e%2e(?:/|%2f)|%252e%252e)",
                r"(?i)(?:/etc/passwd|/proc/self/|/cgi-bin/(?:bash|sh)(?:/|$))",
                r"(?i)\$\{jndi:",
                r"^/\[path-traversal\]$",
            ])
            .expect("constant regexes"),
            sources: HashMap::new(),
            by_last_seen: BTreeSet::new(),
            last_gc: 0,
        }
    }

    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// Stateless exploit-signature checks: no per-source state is read or
    /// written, so they apply before the allowlist and capacity gates.
    fn stateless_checks(&self, event: &Event) -> Finding {
        let mut finding = Finding::default();
        if let Some(http) = &event.http {
            let path = http.path.as_str().split('?').next().unwrap_or_default();
            if self.exploit.is_match(path) {
                add(&mut finding, "http_exploit_path", 100);
            }
        }
        finding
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
        let stateless = self.stateless_checks(event);
        if self.config.is_allowlisted(src) {
            // Allowlisted sources are never blocked, but exploit signatures
            // from them still surface so a compromised host gets investigated.
            return stateless;
        }
        // Unverified observations cannot poison a victim's counters for later TCP sessions.
        if !event.verified_src {
            return Finding::default();
        }
        if now_secs.saturating_sub(self.last_gc) >= 60 {
            while let Some(&(seen, ip)) = self.by_last_seen.first() {
                if now_secs.saturating_sub(seen) <= 600 {
                    break;
                }
                self.by_last_seen.remove(&(seen, ip));
                self.sources.remove(&ip);
            }
            self.last_gc = now_secs;
        }
        if let Some(state) = self.sources.get_mut(&src) {
            // Existing entries stay fresh on any verified event.
            if state.last_seen != now_secs {
                self.by_last_seen.remove(&(state.last_seen, src));
                self.by_last_seen.insert((now_secs, src));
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
                // A signature hit must not be diluted: `detection_capacity`
                // would downgrade the decision to Notify.
                if !stateless.rules.is_empty() {
                    return stateless;
                }
                return Finding {
                    score: 40,
                    rules: vec!["detection_capacity".to_owned()],
                    risk: 0,
                };
            }
            self.sources.insert(
                src,
                SourceWindow {
                    last_seen: now_secs,
                    risk_at: now_secs,
                    ..Default::default()
                },
            );
            self.by_last_seen.insert((now_secs, src));
        }
        let state = self.sources.get_mut(&src).expect("inserted above");
        // Decay first, on every event that reaches per-source state (R2.2).
        state.decay_risk(now_secs, self.config.policy.risk_half_life_secs);
        let mut finding = stateless;
        if !finding.rules.is_empty() {
            state.contribute(RiskRule::Signature, 100, now_secs, &self.config.policy);
        }
        if event.kind == EventKind::HoneypotTouch {
            // One curious connection is evidence, not grounds to block.
            add(&mut finding, "honeypot_touch", 60);
            state.contribute(RiskRule::HoneypotTouch, 60, now_secs, &self.config.policy);
        }
        if event.kind == EventKind::AuthFail {
            let (threshold, window, weight, rule, risk_rule) = match event.service {
                Service::Ssh => (
                    self.config.policy.ssh_failures,
                    60,
                    100,
                    "ssh_bruteforce",
                    RiskRule::AuthShort,
                ),
                Service::Db => (
                    self.config.policy.ssh_failures,
                    60,
                    100,
                    "db_auth_fail",
                    RiskRule::AuthShort,
                ),
                Service::Synapcores => (
                    self.config.policy.ssh_failures,
                    60,
                    100,
                    "aidb_auth_fail",
                    RiskRule::AuthShort,
                ),
                Service::Smtp => (10, 300, 80, "smtp_auth_fail", RiskRule::SmtpAuthFail),
                Service::Http => (
                    self.config.policy.ssh_failures,
                    60,
                    100,
                    "http_auth_fail",
                    RiskRule::AuthShort,
                ),
                Service::Honeypot => (
                    self.config.policy.ssh_failures,
                    60,
                    100,
                    "honeypot_auth_fail",
                    RiskRule::AuthShort,
                ),
                _ => (
                    self.config.policy.ssh_failures,
                    60,
                    100,
                    "auth_fail",
                    RiskRule::AuthShort,
                ),
            };
            let failures = state.auth.entry(event.service).or_default();
            push_window(failures, now_secs, window, threshold);
            if failures.len() >= threshold {
                add(&mut finding, rule, weight);
                state.contribute(risk_rule, weight, now_secs, &self.config.policy);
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
        if let Some(http) = &event.http {
            if (400..500).contains(&http.status) {
                push_window(
                    &mut state.http_errors,
                    now_secs,
                    30,
                    self.config.policy.http_scan_requests,
                );
                if state.http_errors.len() >= self.config.policy.http_scan_requests {
                    add(&mut finding, "http_scan", 80);
                    state.contribute(RiskRule::HttpScan, 80, now_secs, &self.config.policy);
                }
            }
        }
        if matches!(event.kind, EventKind::Scan) {
            state
                .ports
                .retain(|_, last| now_secs.saturating_sub(*last) < 10);
            if let Some(port) = event.dst_port {
                if state.ports.contains_key(&port) || state.ports.len() < 20 {
                    state.ports.insert(port, now_secs);
                }
                if state.ports.len() >= 20 {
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
        ev.http.as_mut().unwrap().path = BoundedStr::new("/missing");
        for t in 1..29 {
            assert_eq!(detector.evaluate(&ev, t).score, 0);
        }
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
        let mut detector = Detector::new(&cfg);
        let mut policy = Policy::new(&cfg);
        let mut seed = 0x13a9_457bu32;
        for n in 0..100_000u64 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let ip = IpAddr::V4(seed.into());
            let mut ev = Event::new("campaign", Service::Ssh, EventKind::AuthFail, Some(ip));
            ev.verified_src = seed & 1 == 1;
            let now = n / 100;
            detector.evaluate(&ev, now);
            let finding = Finding {
                score: seed % 1000,
                rules: vec![],
                risk: 0,
            };
            let action = policy.decide(&ev, &finding, now);
            if action.action == ActionKind::Block {
                assert!(ev.verified_src);
                assert!(!cfg.is_allowlisted(ip));
                assert!(!cfg.shared_sources.iter().any(|net| contains_ip(net, ip)));
                assert!(finding.score >= cfg.policy.block_score);
                assert!(action.ttl_secs <= cfg.policy.max_ttl_secs);
            }
            assert!(detector.source_count() <= cfg.policy.max_sources);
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
            let ev = http_event("203.0.113.6", "/missing", 404);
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

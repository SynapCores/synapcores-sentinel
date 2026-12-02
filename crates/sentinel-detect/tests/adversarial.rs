//! Cross-component invariants, driven by a mock monotonic clock and hostile evidence.
use sentinel_core::{ActionKind, Config, Event, EventKind, Finding, Mode, PolicyConfig, Service};
use sentinel_detect::{Detector, Policy};

fn failure(ip: &str) -> Event {
    let mut event = Event::new(
        "trusted_fixture",
        Service::Ssh,
        EventKind::AuthFail,
        Some(ip.parse().unwrap()),
    );
    event.verified_src = true;
    event
}

fn finding() -> Finding {
    Finding {
        score: 100,
        rules: vec!["fixture".into()],
        risk: 0,
    }
}

#[test]
fn stale_enforcement_failure_cannot_release_a_newer_reservation() {
    let cfg = Config {
        mode: Mode::Enforce,
        policy: PolicyConfig {
            base_ttl_secs: 1,
            max_ttl_secs: 4,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut policy = Policy::new(&cfg);
    let event = failure("192.0.2.40");
    let first = policy.decide(&event, &finding(), 0);
    let second = policy.decide(&event, &finding(), 1);
    assert_eq!(first.action, ActionKind::Block);
    assert_eq!(second.action, ActionKind::Block);
    assert_ne!(first.proposal_id, second.proposal_id);
    policy.enforcement_failed(event.src.unwrap(), first.proposal_id.unwrap());
    assert_eq!(
        policy.decide(&event, &finding(), 2).action,
        ActionKind::Ignore
    );

    policy.enforcement_failed(event.src.unwrap(), second.proposal_id.unwrap());
    // Duplicate error delivery must not erase the earlier successful offense.
    policy.enforcement_failed(event.src.unwrap(), second.proposal_id.unwrap());
    let retry = policy.decide(&event, &finding(), 2);
    assert_eq!(retry.action, ActionKind::Block);
    assert_eq!(retry.ttl_secs, 4);
    assert_ne!(retry.proposal_id, second.proposal_id);
    policy.enforcement_failed(event.src.unwrap(), second.proposal_id.unwrap());
    assert_eq!(
        policy.decide(&event, &finding(), 3).action,
        ActionKind::Ignore
    );
}

#[test]
fn evidence_wall_clock_never_changes_the_sixty_second_window() {
    let cfg = Config::default();
    let mut expired = Detector::new(&cfg);
    let mut inside = Detector::new(&cfg);
    let mut event = failure("192.0.2.41");
    for index in 0..4 {
        event.ts_ms = if index % 2 == 0 { 0 } else { u64::MAX };
        assert_eq!(expired.evaluate(&event, 0).score, 0);
        assert_eq!(inside.evaluate(&event, 0).score, 0);
    }
    assert_eq!(inside.evaluate(&event, 59).score, 100);
    assert_eq!(expired.evaluate(&event, 60).score, 0);
}

#[test]
fn changing_ipv4_wire_encoding_does_not_reset_attack_counters() {
    let mut detector = Detector::new(&Config::default());
    for _ in 0..2 {
        assert_eq!(detector.evaluate(&failure("192.0.2.42"), 0).score, 0);
    }
    for _ in 0..2 {
        assert_eq!(detector.evaluate(&failure("::ffff:192.0.2.42"), 0).score, 0);
    }
    let scored = detector.evaluate(&failure("::ffff:192.0.2.42"), 0);
    assert_eq!(scored.score, 100);
    assert_eq!(detector.source_count(), 1);
}

#[test]
fn expired_capacity_recovers_without_evicting_live_counter_state() {
    let cfg = Config {
        policy: PolicyConfig {
            max_sources: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut detector = Detector::new(&cfg);
    // The resident source carries real risk (a fired rule), so the detector's
    // low-risk eviction cannot displace it and capacity is genuinely exhausted.
    for t in 0..5 {
        detector.evaluate(&failure("192.0.2.43"), t);
    }
    let full = detector.evaluate(&failure("192.0.2.44"), 600);
    assert!(full.rules.iter().any(|r| r == "detection_capacity"));
    // Retain long-window evidence and risk beyond the old ten-minute cutoff.
    // After eleven default half-lives, even capped risk has decayed below one.
    let recovered = detector.evaluate(&failure("192.0.2.44"), 9_904);
    assert_eq!(recovered.score, 0);
    assert_eq!(detector.source_count(), 1);

    let mut policy = Policy::new(&cfg);
    assert_eq!(
        policy.decide(&failure("192.0.2.43"), &finding(), 0).action,
        ActionKind::WouldBlock
    );
    assert_eq!(
        policy
            .decide(&failure("192.0.2.44"), &finding(), 600)
            .action,
        ActionKind::Refused
    );
    assert_eq!(
        policy
            .decide(&failure("192.0.2.44"), &finding(), 86_400)
            .action,
        ActionKind::WouldBlock
    );
}

#[test]
fn operator_limits_reject_zero_or_unbounded_counter_budgets() {
    for policy in [
        PolicyConfig {
            ssh_failures: 0,
            ..Default::default()
        },
        PolicyConfig {
            ssh_failures: 257,
            ..Default::default()
        },
        PolicyConfig {
            http_scan_requests: 257,
            ..Default::default()
        },
        PolicyConfig {
            stuffing_users: 129,
            ..Default::default()
        },
        PolicyConfig {
            max_sources: 1_000_001,
            ..Default::default()
        },
        PolicyConfig {
            max_blocks_per_minute: 0,
            ..Default::default()
        },
        PolicyConfig {
            max_ttl_secs: 86_401,
            ..Default::default()
        },
    ] {
        assert!(Config {
            policy,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
}

#[test]
fn overlapping_external_failures_preserve_the_confirmed_deadline() {
    let config = Config {
        mode: Mode::Enforce,
        ..Default::default()
    };
    let mut policy = Policy::new(&config);
    let event = failure("192.0.2.80");
    let original = policy.decide(&event, &finding(), 0);
    let original_id = original.proposal_id.unwrap();
    policy.enforcement_succeeded(event.src.unwrap(), original_id);
    let extension = policy.decide_external(&event, 1200, 1, "reviewed model");
    assert_eq!(extension.action, ActionKind::Block);
    let overlap = policy.decide_external(&event, 2400, 2, "second model");
    assert_eq!(overlap.action, ActionKind::Ignore);
    policy.enforcement_failed(event.src.unwrap(), extension.proposal_id.unwrap());
    assert_eq!(
        policy.decide(&event, &finding(), 3).action,
        ActionKind::Ignore
    );
    assert_eq!(
        policy.decide(&event, &finding(), 599).action,
        ActionKind::Ignore
    );
    policy.enforcement_failed(event.src.unwrap(), original_id);
    assert_eq!(
        policy.decide(&event, &finding(), 599).action,
        ActionKind::Ignore,
        "a contradictory late result cannot erase a confirmed block"
    );
}

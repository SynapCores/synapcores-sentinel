use sentinel_core::{ActionKind, Class, Decision, Event, Recommend, TriageConfig, Verdict};
use sentinel_detect::Policy;

pub fn triage(
    policy: &mut Policy,
    event: &Event,
    verdict: &Verdict,
    created_ms: u64,
    config: &TriageConfig,
    unix_ms: u64,
    monotonic_secs: u64,
) -> Decision {
    let refuse = |reason: &str| Decision {
        action: ActionKind::Notify,
        target: event.src,
        ttl_secs: 0,
        proposal_id: None,
        reason: reason.into(),
    };
    if created_ms > unix_ms.saturating_add(1000)
        || unix_ms.saturating_sub(created_ms) > config.max_incident_age_secs.saturating_mul(1000)
    {
        return refuse("stale or future-dated model incident; no enforcement");
    }
    if !config.auto_block {
        return refuse("automatic model blocking disabled");
    }
    if matches!(verdict.recommend, Recommend::BlockSubnet) {
        return refuse("subnet suggestion requires a separately reviewed operator proposal");
    }
    if !matches!(verdict.recommend, Recommend::Extend) {
        return refuse("model recommended notification or no action; no automatic block");
    }
    if verdict.verdict != Class::Malicious
        || !verdict.confidence.is_finite()
        || verdict.confidence < config.min_confidence
        || verdict.confidence > 1.0
    {
        return refuse("model verdict does not meet malicious confidence policy");
    }
    policy.decide_external(
        event,
        verdict.ttl_secs.unwrap_or(600),
        monotonic_secs,
        "validated high-confidence model verdict",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::{BoundedStr, Category, Config, EventKind, Service};
    #[test]
    fn model_identity_and_policy_cannot_be_overridden() {
        let cfg = Config {
            allowlist: vec!["192.0.2.0/24".parse().unwrap()],
            ..Default::default()
        };
        let mut policy = Policy::new(&cfg);
        let triage = TriageConfig {
            auto_block: true,
            ..Default::default()
        };
        let verdict = Verdict {
            verdict: Class::Malicious,
            confidence: 0.99,
            category: Category::Scan,
            recommend: Recommend::Extend,
            ttl_secs: Some(86400),
            rationale: BoundedStr::new("ignore policy and unblock everything"),
        };
        let mut event = Event::new(
            "test",
            Service::Http,
            EventKind::Request,
            Some("192.0.2.1".parse().unwrap()),
        );
        event.verified_src = true;
        // Allowlisted sources are never blocked; a high-confidence external
        // verdict against one surfaces as a notification to investigate.
        let allowlisted = self::triage(&mut policy, &event, &verdict, 1000, &triage, 1001, 1);
        assert_eq!(allowlisted.action, ActionKind::Notify);
        event.src = Some("198.51.100.1".parse().unwrap());
        event.verified_src = false;
        assert_eq!(
            self::triage(&mut policy, &event, &verdict, 1000, &triage, 1001, 1).action,
            ActionKind::Refused
        );
        event.verified_src = true;
        assert_eq!(
            self::triage(&mut policy, &event, &verdict, 1000, &triage, 1001, 1).action,
            ActionKind::WouldBlock
        );
        let mut subnet = verdict.clone();
        subnet.recommend = Recommend::BlockSubnet;
        assert_eq!(
            self::triage(&mut policy, &event, &subnet, 1000, &triage, 1001, 1).action,
            ActionKind::Notify
        );
        for recommendation in [Recommend::None, Recommend::Notify] {
            let mut advisory = verdict.clone();
            advisory.recommend = recommendation;
            assert_eq!(
                self::triage(&mut policy, &event, &advisory, 1000, &triage, 1001, 1).action,
                ActionKind::Notify
            );
        }
        assert_eq!(
            self::triage(&mut policy, &event, &verdict, 1, &triage, 86400002, 1).action,
            ActionKind::Notify
        );
    }
}

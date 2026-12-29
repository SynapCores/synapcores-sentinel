use super::{assess, Asset};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
pub struct Readiness {
    pub model: &'static str,
    pub negotiated: bool,
    pub enforced: bool,
    pub score: Option<u32>,
    pub recognized_percent: Option<u32>,
    pub total: usize,
    pub parameter_matches: usize,
    pub nist_hybrids: usize,
    pub other_hybrids: usize,
    pub classical: usize,
    pub mismatches: usize,
    pub unknown: usize,
}

/// Measure declaration alignment only. Unknowns remain in the denominator.
pub fn readiness(assets: &[Asset]) -> Readiness {
    let mut result = Readiness {
        model: "transport-v2",
        negotiated: false,
        enforced: false,
        score: None,
        recognized_percent: None,
        total: 0,
        parameter_matches: 0,
        nist_hybrids: 0,
        other_hybrids: 0,
        classical: 0,
        mismatches: 0,
        unknown: 0,
    };
    let mut seen = BTreeSet::new();
    for a in assets {
        let id = a
            .parameter
            .filter(|_| a.class == super::Class::StandardParameter)
            .unwrap_or(&a.algorithm);
        if !seen.insert((&a.source, &a.directive, id.to_ascii_lowercase())) {
            continue;
        }
        result.total += 1;
        match assess(a).disposition {
            "parameter_match" => result.parameter_matches += 1,
            "hybrid_review" if a.standard.is_some() => result.nist_hybrids += 1,
            "hybrid_review" => result.other_hybrids += 1,
            "migration_review" => result.classical += 1,
            "purpose_mismatch" => result.mismatches += 1,
            _ => result.unknown += 1,
        }
    }
    let known = result.total - result.unknown;
    result.recognized_percent = (known * 100).checked_div(result.total).map(|n| n as u32);
    result
}

impl Readiness {
    pub fn with_tls(mut self, tls: Option<&crate::cbom::Tls>) -> Self {
        if let Some(t) = tls {
            self.negotiated = true;
            self.enforced = t.hybrid() && t.enforced;
            self.score = Some(if self.enforced {
                100
            } else if t.hybrid() {
                50
            } else {
                0
            });
        }
        self
    }
}

#[test]
fn scoring() {
    let score =
        |names: &[&str]| readiness(&names.iter().map(|n| super::identify(n)).collect::<Vec<_>>());
    assert_eq!(score(&[]).score, None);
    assert_eq!(score(&["unknown"]).score, None);
    let r = score(&[
        "ML-KEM-768",
        "MLKEM768",
        "X25519MLKEM768",
        "ssh-rsa",
        "unknown",
    ]);
    assert_eq!(
        (r.total, r.score, r.recognized_percent),
        (4, None, Some(75))
    );
    assert_eq!(score(&["sntrup761x25519-sha512"]).score, None);
}

#[test]
fn scores_require_observations() {
    let mut tls = crate::cbom::Tls {
        host: None,
        protocol: "TLSv1_3".into(),
        observed_ms: 1,
        group: Some("X25519MLKEM768".into()),
        provider: "aws-lc-rs".into(),
        cipher_suite: "TLS13_AES_256_GCM_SHA384".into(),
        enforced: false,
    };
    assert_eq!(readiness(&[]).with_tls(Some(&tls)).score, Some(50));
    tls.enforced = true;
    assert_eq!(readiness(&[]).with_tls(Some(&tls)).score, Some(100));
    tls.group = Some("X25519".into());
    assert_eq!(readiness(&[]).with_tls(Some(&tls)).score, Some(0));
}

//! Bounded service evidence. Host identity and the TLS decision always come from the hub.
use sentinel_core::BoundedStr;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Listener {
    service: BoundedStr<64>,
    port: u16,
    group: Option<BoundedStr<96>>,
    protocol: Option<BoundedStr<32>>,
    certificate: Option<BoundedStr<64>>,
    hybrid: Option<bool>,
    conflict: bool,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    observed_ms: u64,
    partial: bool,
    services: Vec<BoundedStr<64>>,
    declared: u64,
    classical: u64,
    invalid_certificates: u64,
    weak_signatures: u64,
    listeners: Vec<Listener>,
}
fn count(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}
pub fn project(scan: &Value) -> Value {
    let mut names = BTreeSet::new();
    for proc in scan["services"]["processes"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if let Some(name) = proc["service"].as_str() {
            names.insert(name);
        }
    }
    let listeners = scan["listeners"]
        .as_array()
        .into_iter()
        .flatten()
        .take(16)
        .map(|o| {
            let field = |v: &Value| v.as_str().map(BoundedStr::<64>::new);
            Listener {
                service: field(&o["service"]).unwrap_or_default(),
                port: o["address"]
                    .as_str()
                    .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
                    .map_or(0, |a| a.port()),
                group: o["group"].as_str().map(BoundedStr::new),
                protocol: o["protocol"].as_str().map(BoundedStr::new),
                certificate: field(&o["leaf"]["sha256"]),
                hybrid: o["hybrid"].as_bool(),
                conflict: o["declaration_conflict"] == true,
            }
        })
        .collect();
    json!(Summary {
        observed_ms: count(&scan["observed_ms"]),
        partial: scan["truncated"] == true
            || scan["services"]["partial"] == true
            || count(&scan["source_errors"]) > 0
            || count(&scan["materials"]["certificate_errors"]) > 0,
        services: names.into_iter().take(32).map(BoundedStr::new).collect(),
        declared: count(&scan["readiness"]["total"]),
        classical: count(&scan["readiness"]["classical"]),
        invalid_certificates: count(&scan["materials"]["outside_validity"]),
        weak_signatures: count(&scan["materials"]["weak_signatures"]),
        listeners
    })
}
pub(crate) fn sanitize(v: &Value) -> Option<Value> {
    let s: Summary = serde_json::from_value(v.clone()).ok()?;
    if s.services.len() > 32 || s.listeners.len() > 16 || s.observed_ms == 0 {
        return None;
    }
    Some(json!(s))
}
pub(crate) fn row(id: &str, local: &Value, tls: &Value, now: u64) -> Value {
    let recent = |time: &Value| {
        time.as_u64()
            .is_some_and(|t| t > 0 && t <= now && now - t <= 3600000)
    };
    let stale = !recent(&local["observed_ms"]);
    let current = recent(&tls["observed_ms"]);
    let exposed = local["listeners"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|s| s["hybrid"] == false);
    let conflict = local["listeners"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|s| s["conflict"] == true);
    let open = tls["hybrid"] == false || exposed;
    let unknown = stale
        || !current
        || local["partial"] != false
        || local["listeners"]
            .as_array()
            .is_none_or(|l| l.is_empty() || l.iter().any(|s| !s["hybrid"].is_boolean()));
    let issue = conflict
        || tls["policy_restricted"] == true
        || count(&local["invalid_certificates"]) > 0
        || count(&local["weak_signatures"]) > 0
        || tls["target_kex_match"] == false;
    let policy = if !current || !tls["policy_revision"].is_number() {
        "unknown"
    } else if tls["target_kex_match"] == false {
        "outside_target"
    } else if tls["policy_restricted"] == true {
        "restricted"
    } else if tls["agent_revision"] != tls["policy_revision"] {
        "pending_ack"
    } else if tls["target_kex_match"] == true {
        "matched"
    } else {
        "unknown"
    };
    json!({"host":id,"agent_report":local,"scan_stale":stale,"transport_stale":!current,
        "negotiated":tls["group"],"enforced":tls["enforced"],"policy":policy,
        "hndl":if open{"observed_exposure"}else if unknown{"unknown"}else{"no_exposure_observed"},
        "severity":if open || issue{"high"}else if unknown || policy!="matched" || tls["enforced"]!=true{"review"}else{"low"}})
}
#[test]
fn incomplete_evidence_cannot_clear_exposure() {
    let mut scan = json!({"observed_ms":1,"listeners":[{"hybrid":false,"address":"127.0.0.1:443","raw":"private"}]});
    let local = project(&scan);
    assert!(!local.to_string().contains("private"));
    assert_eq!(row("h", &local, &Value::Null, 5)["severity"], "high");
    scan["listeners"] = json!([]);
    assert_eq!(
        row("h", &project(&scan), &Value::Null, 5)["hndl"],
        "unknown"
    );
    scan["host"] = json!("forged");
    assert!(sanitize(&scan).is_none());
}

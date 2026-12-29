use sentinel_pqc::{assess, discover_with, readiness, Class, Discovery, REVISION, SCOPE};
use sentinel_report::Reporter;
use serde_json::{json, Value};

pub async fn refresh(
    reporter: &Reporter,
    paths: &[std::path::PathBuf],
    config: &sentinel_core::DiscoveryConfig,
) -> Value {
    let config = config.clone();
    let paths = paths.to_vec();
    let value = tokio::task::spawn_blocking(move || {
        let scan=discover_with(&config.pqc_include_dirs);
        let services = sentinel_pqc::services::Services::local();
        let mut snapshot = project(scan);
        let inventory=sentinel_pqc::materials::discover(&paths);
        for row in snapshot["findings"].as_array_mut().into_iter().flatten(){
            row["candidate_pids"]=json!(services.processes.iter().filter(|p|row["service"]==p.service).take(8).map(|p|p.pid).collect::<Vec<_>>());
        }
        let mut observations=Vec::new();
        for listener in config.pqc_listeners{
            let mut obs=listener.observe().unwrap_or_else(|_|json!({"service":listener.service,"address":listener.address,"finding":"probe_unavailable"}));
            obs["listener_pids"]=json!(services.owners(listener.address));
            if let Some(leaf)=obs["chain"].get(0){
                let fingerprint=leaf["sha256"].clone();
                let signature=leaf["signature_algorithm"].clone();
                let sources:Vec<_>=inventory.certificates.iter().filter(|c|fingerprint==c.sha256).take(4).map(|c|&c.source).collect();
                obs["leaf"]=json!({"method":"certificate","sha256":fingerprint,"signature_algorithm":signature,"matching_files":sources});
            }
            if let Some(chain)=obs.get_mut("chain"){*chain=json!(chain.as_array().into_iter().flatten().take(8).map(|c|&c["sha256"]).collect::<Vec<_>>());}
            if obs["hybrid"]==false{tracing::warn!(service=%listener.service,"hybrid_unconfirmed");}
            observations.push(obs);
        }
        snapshot["listeners"]=json!(observations);
        snapshot["schema_version"]=json!(2);
        snapshot["host"]=json!(sentinel_pqc::services::hostname());
        snapshot["services"]=json!(services);


        snapshot["materials"] = json!({
         "weak_signatures":inventory.certificates.iter().filter(|c|matches!(c.signature_oid.as_str(),"1.2.840.113549.1.1.4"|"1.2.840.113549.1.1.5"|"1.2.840.10045.4.1")).count(),
         "certificates":inventory.certificates.len(),
         "outside_validity":inventory.certificates.iter().filter(|c|!c.time_valid).count(),
         "certificate_errors":inventory.certificate_errors.len(),
         "openssl_providers":inventory.openssl_providers.iter().take(16).collect::<Vec<_>>(),
         "provider_unavailable":inventory.provider_unavailable,
        });
        snapshot
    })
    .await
    .unwrap_or_else(|_| json!({"status":"unavailable"}));
    if let Err(err) = reporter.set_component("pqc", value.clone()) {
        tracing::warn!(%err,"PQC projection unavailable");
        let _ = reporter.set_component("pqc", json!({"status":"unavailable"}));
    }
    value
}

pub(crate) fn alerts(scan: &Value) -> Vec<Value> {
    let listeners = scan["listeners"].as_array().map_or(&[][..], Vec::as_slice);
    let mut alerts = Vec::new();
    for (code, n) in [
        (
            "weak_signature",
            scan["materials"]["weak_signatures"].as_u64().unwrap_or(0),
        ),
        (
            "certificate_invalid",
            scan["materials"]["outside_validity"].as_u64().unwrap_or(0),
        ),
        (
            "declaration_conflict",
            listeners
                .iter()
                .filter(|s| s["declaration_conflict"] == true)
                .count() as u64,
        ),
        (
            "classical_listener",
            listeners.iter().filter(|s| s["hybrid"] == false).count() as u64,
        ),
        (
            "probe_failed",
            listeners
                .iter()
                .filter(|s| s["finding"] == "probe_unavailable")
                .count() as u64,
        ),
        (
            "weak_listener",
            listeners
                .iter()
                .filter(|s| {
                    ["signature", "cipher_suite", "group"].iter().any(|key| {
                        let name = s[*key].as_str().unwrap_or("").to_ascii_lowercase();
                        name == "ssh-rsa"
                            || name.contains("sha1")
                            || name.contains("3des")
                            || name.contains("rc4")
                            || name.contains("cbc")
                    })
                })
                .count() as u64,
        ),
    ] {
        if n > 0 {
            alerts.push(json!({"type":"pqc_alert","finding":code,"count":n,"action":"notify"}));
        }
    }
    alerts
}

fn project(scan: Discovery) -> Value {
    // Limit public rows and never forward unrecognized configuration strings.
    let findings: Vec<_> = scan
        .assets
        .iter()
        .take(32)
        .map(|asset| {
            let f = assess(asset);
            json!({"algorithm":if asset.class==Class::Unknown{"unrecognized"}else{&asset.algorithm},
 "method":asset.method,"service":asset.service,"attribution":asset.attribution,"directive":asset.directive,"line":asset.line,"source":asset.source,
 "standard":asset.standard,"disposition":f.disposition,"action":f.action})
        })
        .collect();
    let files = scan.sources.iter().filter(|s| s.status == "read").count();
    json!({"observed_ms":sentinel_core::unix_ms(),"registry_revision":REVISION,"scope":SCOPE,
 "readiness":readiness(&scan.assets),"files_read":files,"source_errors":scan.sources.len()-files,
 "certificate_references":scan.certificate_references.iter().take(16).collect::<Vec<_>>(),
 "truncated":scan.truncated || scan.certificate_references.len()>16,"omitted_rows":scan.assets.len()-findings.len(),"findings":findings})
}

#[test]
fn public_rows_are_bounded_and_redacted() {
    let scan = Discovery {
        assets: (0..40)
            .map(|_| sentinel_pqc::identify("untrusted-data"))
            .collect(),
        ..Default::default()
    };
    let v = project(scan);
    assert_eq!(v["omitted_rows"], 8);
    assert!(v["readiness"]["score"].is_null());
    assert!(!v.to_string().contains("untrusted-data"));
}

#[test]
fn legacy_and_expired_are_alerted_without_source_invention() {
    let rows = alerts(
        &json!({"listeners":[{"signature":"ssh-rsa","hybrid":false,"declaration_conflict":true}],"materials":{"outside_validity":1}}),
    );
    assert_eq!(rows.len(), 4);
    assert!(rows
        .iter()
        .all(|r| r["action"] == "notify" && r["src"].is_null()));
}

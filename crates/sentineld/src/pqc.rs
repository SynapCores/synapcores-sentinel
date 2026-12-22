use sentinel_pqc::{assess, discover, readiness, Class, Discovery, REVISION, SCOPE};
use sentinel_report::Reporter;
use serde_json::{json, Value};

pub async fn refresh(reporter: &Reporter, paths: &[std::path::PathBuf]) {
    let paths = paths.to_vec();
    let value = tokio::task::spawn_blocking(move || {
        let mut snapshot = project(discover());
        let inventory = sentinel_pqc::materials::discover(&paths);
        snapshot["materials"] = json!({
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
    if let Err(err) = reporter.set_component("pqc", value) {
        tracing::warn!(%err,"PQC projection unavailable");
        let _ = reporter.set_component("pqc", json!({"status":"unavailable"}));
    }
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
 "directive":asset.directive,"line":asset.line,"source":asset.source,
 "standard":asset.standard,"disposition":f.disposition,"action":f.action})
        })
        .collect();
    let files = scan.sources.iter().filter(|s| s.status == "read").count();
    json!({"observed_ms":sentinel_core::unix_ms(),"registry_revision":REVISION,"scope":SCOPE,
 "readiness":readiness(&scan.assets),"files_read":files,"source_errors":scan.sources.len()-files,
 "truncated":scan.truncated,"omitted_rows":scan.assets.len()-findings.len(),"findings":findings})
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

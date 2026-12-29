//! CycloneDX 1.6. Keep declarations, X.509 evidence and runtime observations distinct.
use crate::{materials::Materials, Asset, REVISION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Serialize, Deserialize)]
pub struct Tls {
    pub observed_ms: u64,
    pub protocol: String,
    pub cipher_suite: String,
    pub group: Option<String>,
    pub provider: String,
    #[serde(default)]
    pub enforced: bool,
    #[serde(default)]
    pub host: Option<String>,
}

impl Tls {
    pub fn hybrid(&self) -> bool {
        self.protocol == "TLSv1_3"
            && self.group.as_deref().is_some_and(|g| {
                matches!(
                    g.to_ascii_lowercase().as_str(),
                    "x25519mlkem768" | "secp256r1mlkem768"
                )
            })
    }
}
fn prop(name: &str, value: impl ToString) -> Value {
    json!({"name":format!("synapcores:sentinel:{name}"),"value":value.to_string()})
}

pub fn export(assets: &[Asset], m: &Materials, tls: &[Tls], incomplete: bool) -> Value {
    let mut components = Vec::new();
    for (i, a) in assets.iter().enumerate() {
        let mut props = vec![
            prop("source", &a.source),
            prop("directive", &a.directive),
            prop(
                "evidence",
                if a.method == "declared" {
                    "declaration"
                } else {
                    a.method
                },
            ),
            prop("service", a.service.unwrap_or("unknown")),
            prop("attribution", a.attribution.unwrap_or("unknown")),
            prop("conformance", "unverified"),
            prop("finding", crate::assess(a).disposition),
        ];
        if let Some(line) = a.line {
            props.push(prop("line", line))
        }
        if let Some(s) = a.standard {
            props.push(prop("component-standard", s))
        }
        if let Some(p) = a.parameter {
            props.push(prop("component-parameter", p))
        }
        components.push(json!({"type":"cryptographic-asset","bom-ref":format!("declaration-{i}"),"name":a.algorithm,"cryptoProperties":{"assetType":"algorithm"},"properties":props}));
    }
    for (i, c) in m.certificates.iter().enumerate() {
        components.push(json!({"type":"cryptographic-asset","bom-ref":format!("certificate-{i}"),"name":format!("X.509 {}",c.sha256),
 "hashes":[{"alg":"SHA-256","content":c.sha256}],
 "cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":c.subject,"issuerName":c.issuer,"notValidBefore":c.not_before,"notValidAfter":c.not_after}},
 "properties":[prop("conformance","certificate_only"),prop("source",&c.source),prop("public-key",&c.public_key_algorithm),prop("signature",&c.signature_algorithm),prop("public-key-oid",&c.public_key_oid),prop("signature-oid",&c.signature_oid),prop("time-valid",c.time_valid)]}));
    }
    for (i, p) in m.openssl_providers.iter().enumerate() {
        let mut item = json!({"type":"library","bom-ref":format!("provider-{i}"),"name":format!("OpenSSL provider {}",p.name),"properties":[prop("conformance","provider_only"),prop("status",p.status.as_deref().unwrap_or("unknown"))]});
        if let Some(v) = &p.version {
            item["version"] = json!(v)
        }
        components.push(item);
    }
    for (i, t) in tls.iter().enumerate() {
        components.push(json!({"type":"cryptographic-asset","bom-ref":format!("fleet-tls-{i}"),"name":"Fleet hub TLS",
 "cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":t.protocol,"cipherSuites":[{"name":t.cipher_suite}]}},
 "properties":[prop("evidence","fleet-report"),prop("host",t.host.as_deref().unwrap_or("unknown")),prop("conformance",if t.hybrid(){"hybrid_negotiated"}else{"hybrid_unconfirmed"}),prop("enforced",t.hybrid()&&t.enforced),prop("observed-ms",t.observed_ms),prop("provider",&t.provider),prop("group",t.group.as_deref().unwrap_or("unknown"))]}));
    }
    json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":components,
 "metadata":{"properties":[prop("registry",REVISION),prop("discovery-incomplete",incomplete),prop("certificate-errors",m.certificate_errors.len()),prop("provider-unavailable",m.provider_unavailable)]}})
}

/// Process names, mappings and sockets are correlations only.
pub fn attach_services(bom: &mut Value, services: &crate::services::Services) {
    let host = crate::services::hostname();
    let Some(rows) = bom["components"].as_array_mut() else {
        return;
    };
    for proc in &services.processes {
        let mut props = vec![
            prop("host", &host),
            prop("pid", proc.pid),
            prop("evidence", proc.method),
        ];
        for addr in &proc.listeners {
            props.push(prop("tcp-listener", addr));
        }
        for lib in proc.libraries.iter().flatten() {
            props.push(prop("mapped-library", lib));
        }
        rows.push(json!({"type":"application","bom-ref":format!("process-{}",proc.pid),"name":proc.service,"properties":props}));
    }
}

pub fn link_certificates(
    bom: &mut Value,
    refs: &[crate::CertificateReference],
    materials: &Materials,
) {
    let Some(rows) = bom["components"].as_array_mut() else {
        return;
    };
    for row in rows {
        let Some(cert) = row["bom-ref"]
            .as_str()
            .and_then(|s| s.strip_prefix("certificate-"))
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| materials.certificates.get(n))
        else {
            continue;
        };
        let Some(properties) = row["properties"].as_array_mut() else {
            continue;
        };
        for r in refs.iter().filter(|r| r.path == cert.source).take(16) {
            properties.push(prop(
                "declared-by",
                format!("{} {}:{}", r.service, r.source, r.line),
            ));
        }
    }
}

pub fn attach_posture(bom: &mut Value, posture: &Value) {
    let Some(rows) = bom["components"].as_array_mut() else {
        return;
    };
    for (i, host) in posture["hosts"]
        .as_array()
        .into_iter()
        .flatten()
        .take(1024)
        .enumerate()
    {
        let name = host["host"].as_str().unwrap_or("unknown");
        let mut props = vec![prop("evidence", "agent-summary-and-hub-observation")];
        for field in ["policy", "hndl", "severity", "negotiated"] {
            props.push(prop(field, host[field].as_str().unwrap_or("unknown")));
        }
        props.push(prop("enforced", host["enforced"].to_string()));
        props.push(prop(
            "declared-count",
            host["agent_report"]["declared"].to_string(),
        ));
        rows.push(json!({"type":"device","bom-ref":format!("managed-{i}"),"name":name,"properties":props}));
        for (j, s) in host["agent_report"]["listeners"]
            .as_array()
            .into_iter()
            .flatten()
            .take(16)
            .enumerate()
        {
            let group = s["group"].as_str().unwrap_or("unknown");
            rows.push(json!({"type":"application","bom-ref":format!("managed-{i}-listener-{j}"),"name":s["service"].as_str().filter(|s|!s.is_empty()).unwrap_or("listener"),"properties":[prop("host",name),prop("group",group),prop("port",s["port"].to_string()),prop("evidence","agent-observation"),prop("conformance",if s["conflict"]==true{"declaration_conflict"}else if s["hybrid"]==true{"hybrid_observed"}else{"hybrid_unconfirmed"})]}));
        }
    }
}

use super::escape_html;
use serde_json::Value;
use std::fmt::Write;

pub fn render(p: &Value, tls: &Value) -> String {
    let mut html = String::from(
        r#"<section id="pqc" aria-labelledby="pqc-title"><div class="section-heading"><h2 id="pqc-title">Quantum readiness</h2><p>Local cryptographic evidence</p></div>"#,
    );
    let num = |v: &Value| v.as_u64().unwrap_or_default();
    let label = |v: &Value| escape_html(v.as_str().unwrap_or("—"));
    if tls.is_object() {
        write!(
            html,
            "<p>Refused handshakes {} · Classical downgrades {} · Compatibility mode {} · {}</p>",
            num(&tls["refusals"]),
            num(&tls["downgrades"]),
            tls["policy"]["compat_mode"] == true,
            label(&tls["finding"])
        )
        .unwrap();
        if let Some(revision) = tls["policy_revision"].as_u64() {
            write!(
                html,
                "<p>Signed fleet policy revision {} · {}</p>",
                revision,
                label(&tls["policy_mode"])
            )
            .unwrap();
        }
        for peer in tls["peers"]
            .as_object()
            .into_iter()
            .flat_map(|p| p.values())
        {
            write!(
                html,
                "<p>Peer {} · {} · Hybrid required and negotiated {} · HNDL {}</p>",
                label(&peer["host"]),
                label(&peer["group"]),
                peer["enforced"] == true,
                label(&peer["hndl"])
            )
            .unwrap();
            if peer["target_kex_match"] == false {
                html.push_str("<p>Negotiated group outside the signed policy target.</p>");
            }
            if let Some(revision) = peer["agent_revision"].as_u64() {
                write!(html, "<p>Agent acknowledged revision {revision}</p>").unwrap();
            }
        }
    }
    if p["services"]["partial"] == true {
        html.push_str(
            "<p>Partial process visibility. Some sockets or libraries could not be attributed.</p>",
        );
    }
    for proc in p["services"]["processes"].as_array().into_iter().flatten() {
        let join = |field: &str| {
            proc[field]
                .as_array()
                .map(|a| a.iter().map(label).collect::<Vec<_>>().join(", "))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unobserved".into())
        };
        write!(
            html,
            "<p>Service {} · PID {} · TCP {} · Mapped libraries {}</p>",
            label(&proc["service"]),
            num(&proc["pid"]),
            join("listeners"),
            join("libraries")
        )
        .unwrap();
    }
    for obs in p["listeners"].as_array().into_iter().flatten() {
        write!(
            html,
            "<p>Listener {} · {} · {} · {}</p>",
            label(&obs["service"]),
            label(&obs["address"]),
            label(&obs["group"]),
            label(&obs["finding"])
        )
        .unwrap();
    }
    if tls["protocol"].is_string() {
        write!(html,"<p><strong>Latest fleet hub handshake</strong> · {} · {} · Group {} · {} · Unix ms {}</p>",label(&tls["protocol"]),label(&tls["cipher_suite"]),label(&tls["group"]),label(&tls["provider"]),num(&tls["observed_ms"])).unwrap();
    }
    let m = &p["materials"];
    if m.is_object() {
        write!(html,"<p><strong>Certificate inventory</strong> · {} certificates · {} outside validity dates · {} file errors</p>",num(&m["certificates"]),num(&m["outside_validity"]),num(&m["certificate_errors"])).unwrap();
        if m["provider_unavailable"] == true {
            html.push_str("<p>System OpenSSL provider list unavailable</p>");
        }
        if let Some(list) = m["openssl_providers"].as_array() {
            for provider in list {
                write!(
                    html,
                    "<p>OpenSSL provider · {} · {} · {}</p>",
                    label(&provider["name"]),
                    label(&provider["version"]),
                    label(&provider["status"])
                )
                .unwrap();
            }
        }
    }
    let r = &p["readiness"];
    if !r.is_object() {
        html.push_str("<p>No discovery snapshot available. Run <code>sentinelctl pqc assess --discover</code> on the host.</p></section>");
        return html;
    }
    let score = r["score"]
        .as_u64()
        .map_or("Unscored".into(), |n| format!("{n}/100"));
    let known = r["recognized_percent"]
        .as_u64()
        .map_or("—".into(), |n| format!("{n}%"));
    html.push_str(r#"<div class="cards">"#);
    for (key, value) in [
        ("Readiness", score),
        ("Recognized", known),
        ("Declarations", num(&r["total"]).to_string()),
        ("Classical", num(&r["classical"]).to_string()),
        ("Role conflicts", num(&r["mismatches"]).to_string()),
        ("Unknown", num(&r["unknown"]).to_string()),
    ] {
        write!(
            html,
            r#"<div class="card">{key}<strong>{value}</strong></div>"#
        )
        .unwrap();
    }
    write!(html,"</div><p>{} files read · {} source errors · {} findings omitted · Last scan (Unix ms) {}</p>",num(&p["files_read"]),num(&p["source_errors"]),num(&p["omitted_rows"]),num(&p["observed_ms"])).unwrap();
    if p["truncated"] == true || num(&p["source_errors"]) > 0 {
        html.push_str(
            "<p><strong>Partial discovery.</strong> The score covers only collected evidence.</p>",
        );
    }
    html.push_str("<p>The latest fleet exchange scores 100 for required hybrid KEX, 50 for negotiated hybrid and 0 for classical exchange. Declarations alone are unscored. This sample cannot establish fleet-wide protection or FIPS validation.</p>");
    if let Some(rows) = p["findings"].as_array().filter(|a| !a.is_empty()) {
        html.push_str(r#"<div class="scroll"><table><thead><tr><th>Algorithm</th><th>Service hint</th><th>Source</th><th>Standard</th><th>Finding</th><th>Next step</th></tr></thead><tbody>"#);
        for row in rows {
            write!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}:{} · {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                label(&row["algorithm"]),
                label(&row["service"]),
                label(&row["source"]),
                num(&row["line"]),
                label(&row["directive"]),
                label(&row["standard"]),
                label(&row["disposition"]).replace('_', " "),
                label(&row["action"])
            )
            .unwrap();
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>");
    html
}

pub fn fleet(posture: &Value) -> String {
    let Some(rows) = posture["hosts"].as_array() else {
        return String::new();
    };
    let mut html = String::from(
        r#"<section><h2>Fleet cryptographic posture</h2><div class="scroll"><table><thead><tr><th>Host</th><th>Declared</th><th>Negotiated</th><th>Required hybrid</th><th>Policy</th><th>HNDL</th><th>Severity</th></tr></thead><tbody>"#,
    );
    for row in rows {
        let field = |v: &Value| escape_html(v.as_str().unwrap_or("unknown"));
        let declared = row["agent_report"]["declared"]
            .as_u64()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into());
        let enforced = row["enforced"]
            .as_bool()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".into());
        write!(html,"<tr><td>{}</td><td>{declared}</td><td>{}</td><td>{enforced}</td><td>{}</td><td>{}</td><td>{}</td></tr>",field(&row["host"]),field(&row["negotiated"]),field(&row["policy"]),field(&row["hndl"]),field(&row["severity"])).unwrap();
    }
    write!(html,"</tbody></table></div><p>{} hosts omitted. Service details are reported by agents.</p></section>",posture["omitted"].as_u64().unwrap_or(0)).unwrap();
    html
}

#[test]
fn dashboard_projection() {
    let report = super::Reporter::new(4);
    assert!(report.html().contains("No discovery snapshot"));
    report.set_component("pqc",serde_json::json!({"readiness":{"score":50},"truncated":true,"findings":[{"algorithm":"<script>","source":"test.conf","line":3}]})).unwrap();
    report
        .set_component(
            "fleet_tls",
            serde_json::json!({"group":"<group>","protocol":"TLSv1_3"}),
        )
        .unwrap();
    let html = report.html();
    for expected in [
        "50/100",
        "TLSv1_3",
        "&lt;group&gt;",
        "Partial discovery",
        "&lt;script&gt;",
        "test.conf:3",
    ] {
        assert!(html.contains(expected), "{expected}");
    }
    assert!(!html.contains("<script>"));
}

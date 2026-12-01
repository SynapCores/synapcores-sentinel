#![forbid(unsafe_code)]
//! Bounded read-only reporting. Every displayed string is escaped; payloads,
//! credentials, usernames, headers and model rationale are never rendered.
use anyhow::{ensure, Context, Result};
use sentinel_core::unix_ms;
use sentinel_store::{AuditEntry, MAX_RECORD_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    sync::{Arc, Mutex},
};

pub const CSP: &str = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const LOGO_DATA_URL: &str = include_str!("../assets/synapcores-logo.data-url");
const REPORT_CSS: &str = include_str!("../assets/report.css");
const MAX_KEYS: usize = 512;
const MAX_COMPONENT_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorStatus {
    pub name: String,
    pub status: String,
    pub events: u64,
    pub last_seen_ms: Option<u64>,
    pub errors: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Activity {
    pub observed_ms: u64,
    pub kind: String,
    pub sensor: Option<String>,
    pub source: Option<String>,
    pub service: Option<String>,
    pub score: Option<u64>,
    pub action: Option<String>,
    pub applied: Option<bool>,
    pub rules: Vec<String>,
}

#[derive(Default)]
struct State {
    records: u64,
    events: u64,
    enforcement_applied: u64,
    enforcement_failed: u64,
    triage_completed: u64,
    feed_updates: u64,
    fleet_records: u64,
    counters_overflow: u64,
    sensors: BTreeMap<String, SensorStatus>,
    actions: BTreeMap<String, u64>,
    rules: BTreeMap<String, u64>,
    sources: BTreeMap<String, u64>,
    kinds: BTreeMap<String, u64>,
    recent: VecDeque<Activity>,
    components: BTreeMap<String, Value>,
    environment: Option<Value>,
    started_ms: u64,
    updated_ms: u64,
    mode: Option<String>,
}

#[derive(Clone)]
pub struct Reporter {
    state: Arc<Mutex<State>>,
    max_recent: usize,
}

fn bound(value: &str, limit: usize) -> String {
    let mut output = String::new();
    for ch in value.chars().filter(|ch| !ch.is_control()) {
        if output.len() + ch.len_utf8() > limit {
            break;
        }
        output.push(ch);
    }
    output
}

fn field(value: &Value, key: &str, limit: usize) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(|s| bound(s, limit))
}

fn increment(map: &mut BTreeMap<String, u64>, key: String) -> bool {
    if map.len() < MAX_KEYS || map.contains_key(&key) {
        let entry = map.entry(key).or_default();
        *entry = entry.saturating_add(1);
        true
    } else {
        false
    }
}

fn public_status(value: Value, depth: usize) -> Value {
    if depth > 32 {
        return json!("[depth limit]");
    }
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .filter_map(|(key, value)| {
                    let lower = key.to_ascii_lowercase();
                    let private = lower.contains("password")
                        || lower.contains("secret")
                        || lower.contains("token")
                        || lower.contains("api_key")
                        || matches!(
                            lower.as_str(),
                            "raw"
                                | "body"
                                | "authorization"
                                | "cookie"
                                | "cookies"
                                | "private_key"
                                | "private_key_pem"
                                | "rationale"
                                | "prompt"
                                | "task"
                        );
                    (!private).then(|| (key, public_status(value, depth + 1)))
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(
            values
                .into_iter()
                .take(1024)
                .map(|v| public_status(v, depth + 1))
                .collect(),
        ),
        Value::String(value) => json!(bound(&value, 2048)),
        value => value,
    }
}

impl Reporter {
    pub fn new(max_recent: usize) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                started_ms: unix_ms(),
                ..Default::default()
            })),
            max_recent: max_recent.clamp(1, 4096),
        }
    }

    pub fn register_sensor(&self, name: impl AsRef<str>) {
        let name = bound(name.as_ref(), 64);
        if let Ok(mut state) = self.state.lock() {
            if state.sensors.len() < MAX_KEYS || state.sensors.contains_key(&name) {
                state.sensors.entry(name.clone()).or_insert(SensorStatus {
                    name,
                    status: "waiting".into(),
                    ..Default::default()
                });
            }
        }
    }

    pub fn sensor_health(&self, name: &str, status: &str, error: Option<&str>) {
        self.register_sensor(name);
        if let Ok(mut state) = self.state.lock() {
            if let Some(sensor) = state.sensors.get_mut(&bound(name, 64)) {
                sensor.status = bound(status, 32);
                if let Some(error) = error {
                    sensor.errors = sensor.errors.saturating_add(1);
                    sensor.last_error = Some(bound(error, 200));
                }
            }
        }
    }

    /// Observe a normalized audit payload, never an arbitrary raw log line.
    pub fn observe(&self, record: &Value) {
        self.observe_at(record, unix_ms(), true);
    }

    fn observe_at(&self, record: &Value, now: u64, live: bool) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        state.records = state.records.saturating_add(1);
        if !live && state.records == 1 {
            state.started_ms = now;
        }
        state.updated_ms = now;
        let kind = field(record, "type", 64).unwrap_or_else(|| "other".into());
        if kind == "startup" {
            if let Some(mode) = record["mode"]
                .as_str()
                .filter(|s| matches!(*s, "dry-run" | "enforce"))
            {
                state.mode = Some(mode.into());
            }
        }
        if !increment(&mut state.kinds, kind.clone()) {
            state.counters_overflow += 1;
        }
        let event = &record["event"];
        let decision = &record["decision"];
        let finding = &record["finding"];
        let sensor = field(event, "sensor", 64);
        let source = field(event, "src", 64)
            .or_else(|| field(record, "target", 64))
            .or_else(|| field(decision, "target", 64));
        let service = field(event, "service", 32);
        let action = field(decision, "action", 32).or_else(|| field(record, "action", 32));
        let action = if record["decision_stage"] == "proposal" {
            action.map(|action| format!("proposed_{action}"))
        } else {
            action
        };
        let rules: Vec<_> = finding["rules"]
            .as_array()
            .map(|a| {
                a.iter()
                    .take(32)
                    .filter_map(Value::as_str)
                    .map(|s| bound(s, 64))
                    .collect()
            })
            .unwrap_or_default();
        if kind == "event" {
            state.events = state.events.saturating_add(1);
            if let Some(name) = &sensor {
                if state.sensors.len() < MAX_KEYS || state.sensors.contains_key(name) {
                    let status = state.sensors.entry(name.clone()).or_insert(SensorStatus {
                        name: name.clone(),
                        ..Default::default()
                    });
                    status.events = status.events.saturating_add(1);
                    status.last_seen_ms = Some(now);
                    status.status = if live { "active" } else { "historical" }.into();
                }
            }
            if let Some(source) = &source {
                if !increment(&mut state.sources, source.clone()) {
                    state.counters_overflow += 1;
                }
            }
            if let Some(action) = &action {
                increment(&mut state.actions, action.clone());
            }
            for rule in &rules {
                increment(&mut state.rules, rule.clone());
            }
        } else if kind == "enforcement" {
            if record["applied"] == true {
                state.enforcement_applied += 1;
            } else {
                state.enforcement_failed += 1;
            }
        } else if kind.starts_with("triage") || kind == "incident_verdict" {
            if record.get("verdict").is_some() || kind == "triage_completed" {
                state.triage_completed += 1;
            }
        } else if kind.starts_with("feed") || kind == "intel_update" {
            state.feed_updates += 1;
        } else if kind.starts_with("fleet") {
            state.fleet_records += 1;
        }
        if state.recent.len() == self.max_recent {
            state.recent.pop_front();
        }
        state.recent.push_back(Activity {
            observed_ms: now,
            kind,
            sensor,
            source,
            service,
            score: finding["score"].as_u64(),
            action,
            applied: record["applied"].as_bool(),
            rules,
        });
    }

    /// Components are daemon-owned summaries, not attacker text or credentials.
    pub fn set_component(&self, name: &str, value: Value) -> Result<()> {
        ensure!(
            serde_json::to_vec(&value)?.len() <= MAX_COMPONENT_BYTES,
            "report component exceeds 128 KiB"
        );
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("report state poisoned"))?;
        let name = bound(name, 64);
        ensure!(
            state.components.len() < 32 || state.components.contains_key(&name),
            "too many report components"
        );
        state.components.insert(name, public_status(value, 0));
        Ok(())
    }

    pub fn set_environment(&self, value: Value) -> Result<()> {
        ensure!(
            serde_json::to_vec(&value)?.len() <= MAX_COMPONENT_BYTES,
            "environment report exceeds 128 KiB"
        );
        self.state
            .lock()
            .map_err(|_| anyhow::anyhow!("report state poisoned"))?
            .environment = Some(value);
        Ok(())
    }

    pub fn snapshot(&self) -> Value {
        let Ok(state) = self.state.lock() else {
            return json!({"error":"report state unavailable"});
        };
        let mut sources: Vec<_> = state
            .sources
            .iter()
            .map(|(k, v)| json!({"source":k,"events":v}))
            .collect();
        sources.sort_by(|a, b| {
            b["events"]
                .as_u64()
                .cmp(&a["events"].as_u64())
                .then(a["source"].as_str().cmp(&b["source"].as_str()))
        });
        sources.truncate(50);
        let mode = state
            .components
            .get("configuration")
            .and_then(|v| v["mode"].as_str())
            .or(state.mode.as_deref())
            .unwrap_or("unknown");
        json!({
            "schema_version":1,"mode":mode,"started_ms":state.started_ms,"updated_ms":state.updated_ms,
            "generated_ms":unix_ms(),"records":state.records,"events":state.events,
            "enforcement":{"applied":state.enforcement_applied,"failed":state.enforcement_failed},
            "triage_completed":state.triage_completed,"feed_updates":state.feed_updates,"fleet_records":state.fleet_records,
            "sensors":state.sensors.values().collect::<Vec<_>>(),"actions":state.actions,"rules":state.rules,
            "top_sources":sources,"counter_overflow_events":state.counters_overflow,
            "recent":state.recent.iter().rev().collect::<Vec<_>>(),"components":state.components,"environment":state.environment,
            "retention":{"max_recent":self.max_recent,"max_counter_keys":MAX_KEYS},
            "scope":"Observed activity. Proposed actions are distinct from successful enforcement. Source IPs do not establish a person's identity."
            ,"record_scope":"In-process observations or verified journal replay; persistence and overload loss are reported separately."
        })
    }

    pub fn html(&self) -> String {
        render_html(&self.snapshot())
    }

    /// Atomic current JSON + self-contained HTML. No credentials or raw payloads.
    pub fn export(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        let snapshot = self.snapshot();
        private_write(
            &dir.join("activity.json"),
            &serde_json::to_vec_pretty(&snapshot)?,
        )?;
        private_write(
            &dir.join("activity.html"),
            render_html(&snapshot).as_bytes(),
        )?;
        Ok(())
    }

    /// Verify the chain before replay; stream bounded records rather than loading history.
    pub fn from_audit(path: &Path, max_recent: usize) -> Result<Self> {
        ensure!(path.is_file(), "audit file not found");
        let reporter = Self::new(max_recent);
        let mut reader = BufReader::new(File::open(path)?);
        let mut sequence = 0;
        let mut previous = "0".repeat(64);
        loop {
            let mut bytes = Vec::new();
            let n = (&mut reader)
                .take(MAX_RECORD_BYTES as u64 + 1)
                .read_until(b'\n', &mut bytes)?;
            if n == 0 {
                break;
            }
            ensure!(
                n <= MAX_RECORD_BYTES && bytes.last() == Some(&b'\n'),
                "invalid audit framing"
            );
            let entry: AuditEntry = serde_json::from_slice(&bytes)?;
            sequence += 1;
            ensure!(
                entry.seq == sequence && entry.previous_hash == previous,
                "report audit sequence/chain mismatch"
            );
            let hash = hex::encode(Sha256::digest(serde_json::to_vec(&(
                entry.seq,
                entry.ts_ms,
                &entry.previous_hash,
                &entry.payload,
            ))?));
            ensure!(
                entry.id == hash && entry.hash == hash,
                "report audit hash mismatch"
            );
            previous = entry.hash.clone();
            reporter.observe_at(&entry.payload, entry.ts_ms, false);
        }
        Ok(reporter)
    }
}

fn private_write(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().context("report directory")?;
    let temporary = parent.join(format!(
        ".sentinel-report-{}-{}-{}.tmp",
        std::process::id(),
        unix_ms(),
        path.extension().and_then(|s| s.to_str()).unwrap_or("data")
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(temporary, path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn escape_html(value: &str) -> String {
    value
        .chars()
        .map(|ch| match ch {
            '&' => "&amp;".into(),
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '"' => "&quot;".into(),
            '\'' => "&#39;".into(),
            _ => ch.to_string(),
        })
        .collect()
}

pub fn render_html(snapshot: &Value) -> String {
    let mode_label = match snapshot["mode"].as_str() {
        Some("dry-run") => "DRY-RUN · firewall actions are simulated",
        Some("enforce") => "ENFORCE · successful actions appear as applied blocks",
        _ => "MODE UNKNOWN · inspect configuration before assuming protection",
    };
    let audit_losses = snapshot["components"]["runtime"]["sentinel_audit_dropped_total"]
        .as_u64()
        .map_or("unknown".into(), |v| v.to_string());
    let esc = |v: &Value| escape_html(v.as_str().unwrap_or("—"));
    let mut sensors = String::new();
    for sensor in snapshot["sensors"].as_array().into_iter().flatten() {
        sensors.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(&sensor["name"]),
            esc(&sensor["status"]),
            sensor["events"].as_u64().unwrap_or(0),
            sensor["errors"].as_u64().unwrap_or(0),
            sensor["last_seen_ms"]
                .as_u64()
                .map_or("waiting".into(), |v| v.to_string())
        ));
    }
    let mut rows = String::new();
    for activity in snapshot["recent"].as_array().into_iter().flatten() {
        let rules = activity["rules"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",activity["observed_ms"].as_u64().unwrap_or(0),esc(&activity["kind"]),esc(&activity["sensor"]),esc(&activity["source"]),activity["score"].as_u64().map_or("—".into(),|v|v.to_string()),esc(&activity["action"]),escape_html(&rules)));
    }
    let environment =
        escape_html(&serde_json::to_string_pretty(&snapshot["environment"]).unwrap_or_default());
    let components =
        escape_html(&serde_json::to_string_pretty(&snapshot["components"]).unwrap_or_default());
    let sources =
        escape_html(&serde_json::to_string_pretty(&snapshot["top_sources"]).unwrap_or_default());
    format!(
        r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="{CSP}"><meta http-equiv="refresh" content="15"><title>SynapCores Sentinel | Activity</title><style>{REPORT_CSS}</style></head><body><main id="overview">
<header class="masthead"><a class="brand-logo" href="#overview" aria-label="SynapCores Sentinel overview"><img src="{LOGO_DATA_URL}" alt="SynapCores logo" width="100" height="134"></a><div class="brand-copy"><p class="eyebrow">SynapCores · Security operations</p><h1>SynapCores <span>Sentinel</span></h1><p class="tagline">Know your environment. Observe the signals. Respond with evidence.</p></div><div class="console-meta"><strong>LOCAL CONSOLE</strong><small>Read only · refreshes every 15s</small></div></header>
<nav class="navigation" aria-label="Report sections"><a href="#overview">Overview</a><a href="#sensors">Sensors</a><a href="#activity">Activity</a><a href="#environment">Environment</a><a href="/api/report">JSON report</a></nav>
<div class="mode-banner"><strong>{mode_label}</strong><span>Read only · refreshes every 15 seconds</span></div>
<div class="cards" aria-label="Activity summary"><div class="card">Observed events<strong>{events}</strong><small>Across registered sensors</small></div><div class="card">Applied blocks<strong>{applied}</strong><small>Confirmed enforcement</small></div><div class="card">Enforcement failures<strong>{failed}</strong><small>Responses requiring attention</small></div><div class="card">Triaged incidents<strong>{triaged}</strong><small>Model results recorded</small></div><div class="card">Feed updates<strong>{feeds}</strong><small>Intelligence refresh activity</small></div><div class="card">Audit losses<strong>{audit_losses}</strong><small>Evidence loss accounting</small></div></div>
<section id="sensors" aria-labelledby="sensors-title"><div class="section-heading"><h2 id="sensors-title">Sensors</h2><p>Health and activity from each observation source</p></div><div class="scroll"><table><thead><tr><th>Sensor</th><th>State</th><th>Events</th><th>Errors</th><th>Last seen (Unix ms)</th></tr></thead><tbody>{sensors}</tbody></table></div></section>
<section id="activity" aria-labelledby="activity-title"><div class="section-heading"><h2 id="activity-title">Recent activity</h2><p>Observations, policy proposals and response results</p></div><div class="scroll"><table><thead><tr><th>Time (Unix ms)</th><th>Type</th><th>Sensor</th><th>Source</th><th>Score</th><th>Proposed action</th><th>Rules</th></tr></thead><tbody>{rows}</tbody></table></div></section>
<div class="section-heading"><h2>Operational detail</h2><p>Use browser Find to search this report</p></div><details><summary>Component health, feeds, fleet and triage</summary><pre>{components}</pre></details><details id="environment"><summary>Environment scan and lockdown proposal</summary><pre>{environment}</pre></details><details><summary>Top observed sources</summary><pre>{sources}</pre></details>
<footer class="footer"><strong>SynapCores Sentinel</strong><p>Proposals do not establish successful enforcement; applied counts come only from enforcement results. IP addresses describe observed network sources, not personal identity. Raw credentials and payloads are excluded. Use an authenticated tunnel or gateway for remote access.</p></footer></main></body></html>"##,
        events = snapshot["events"].as_u64().unwrap_or(0),
        applied = snapshot["enforcement"]["applied"].as_u64().unwrap_or(0),
        failed = snapshot["enforcement"]["failed"].as_u64().unwrap_or(0),
        triaged = snapshot["triage_completed"].as_u64().unwrap_or(0),
        feeds = snapshot["feed_updates"].as_u64().unwrap_or(0)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attacker_html_is_text_and_secrets_are_never_projected() {
        let reporter = Reporter::new(20);
        reporter.observe(&json!({"type":"event","event":{"sensor":"<script>alert(1)</script>","src":"192.0.2.1","raw":"secret-password","user":"secret-user"},"finding":{"score":100,"rules":["<img src=x onerror=alert(1)>"]},"decision":{"action":"would_block"}}));
        let html = reporter.html();
        assert!(!html.contains("<script>"));
        assert_eq!(html.matches("<img ").count(), 1);
        assert!(html.contains(r#"src="data:image/png;base64,"#));
        assert!(html.contains(r#"alt="SynapCores logo""#));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("secret-password"));
        assert!(!reporter.snapshot().to_string().contains("secret-user"));
    }
    #[test]
    fn bounded_aggregates_and_distinct_proposal_and_enforcement() {
        let reporter = Reporter::new(4);
        for i in 0..5000 {
            reporter.observe(&json!({"type":"event","event":{"sensor":"ssh","src":format!("source-{i}")},"finding":{"score":100,"rules":["brute_force"]},"decision":{"action":"block"}}));
        }
        reporter.observe(&json!({"type":"enforcement","applied":true}));
        reporter.observe(&json!({"type":"enforcement","applied":false}));
        let snapshot = reporter.snapshot();
        assert_eq!(snapshot["events"], 5000);
        assert_eq!(snapshot["enforcement"]["applied"], 1);
        assert_eq!(snapshot["enforcement"]["failed"], 1);
        assert_eq!(snapshot["recent"].as_array().unwrap().len(), 4);
        assert_eq!(snapshot["counter_overflow_events"], 4488);
        assert_eq!(snapshot["sensors"][0]["events"], 5000);
    }
    #[test]
    fn verified_replay_and_private_atomic_exports() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let mut audit = sentinel_store::AuditLog::open(&state, 65536).unwrap();
        audit.append(json!({"type":"event","event":{"sensor":"ssh","src":"192.0.2.1"},"finding":{"score":100},"decision":{"action":"would_block"}})).unwrap();
        let reporter = Reporter::from_audit(&state.join("audit.jsonl"), 10).unwrap();
        assert_eq!(reporter.snapshot()["events"], 1);
        reporter.export(&temp.path().join("reports")).unwrap();
        assert!(temp.path().join("reports/activity.html").is_file());
        let path = state.join("audit.jsonl");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("192.0.2.1", "192.0.2.2")).unwrap();
        assert!(Reporter::from_audit(&path, 10).is_err());
    }

    #[test]
    fn component_secrets_and_model_rationale_are_excluded() {
        let reporter = Reporter::new(20);
        reporter.set_component("triage",json!({"completed":3,"token":"DONT-RETAIN","nested":{"api_key":"DONT-RETAIN","private_key_pem":"DONT-RETAIN","rationale":"DONT-RETAIN"}})).unwrap();
        assert_eq!(reporter.snapshot()["components"]["triage"]["completed"], 3);
        assert!(!reporter.snapshot().to_string().contains("DONT-RETAIN"));
        assert!(!reporter.html().contains("DONT-RETAIN"));
    }
}

#![forbid(unsafe_code)]
//! Bounded read-only reporting. Every displayed string is escaped; payloads,
//! credentials, usernames and headers are never rendered. Model explanations
//! are projected only from validated verdicts, redacted and escaped as text.
mod pqc;
use anyhow::{ensure, Context, Result};
use sentinel_core::{unix_ms, Verdict};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiActivity {
    #[serde(skip)]
    enforcement_epoch: u64,
    pub observed_ms: u64,
    pub incident_id: Option<String>,
    pub source: Option<String>,
    pub service: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub method: Option<String>,
    pub status: String,
    pub attempts: u64,
    pub verdict: Option<String>,
    pub category: Option<String>,
    pub confidence: Option<f64>,
    pub recommendation: Option<String>,
    pub rationale: Option<String>,
    pub proposed_action: Option<String>,
    pub committed_action: Option<String>,
    pub proposal_id: Option<u64>,
    pub applied: Option<bool>,
}

struct EnforcementReceipt {
    proposal_id: u64,
    target: String,
    applied: bool,
}

#[derive(Default)]
struct State {
    records: u64,
    events: u64,
    enforcement_applied: u64,
    enforcement_failed: u64,
    triage_completed: u64,
    triage_failed: u64,
    feed_updates: u64,
    fleet_records: u64,
    counters_overflow: u64,
    sensors: BTreeMap<String, SensorStatus>,
    actions: BTreeMap<String, u64>,
    rules: BTreeMap<String, u64>,
    sources: BTreeMap<String, u64>,
    kinds: BTreeMap<String, u64>,
    recent: VecDeque<Activity>,
    ai_recent: VecDeque<AiActivity>,
    enforcement_receipts: VecDeque<EnforcementReceipt>,
    enforcement_epoch: u64,
    components: BTreeMap<String, Value>,
    environment: Option<Value>,
    started_ms: u64,
    updated_ms: u64,
    mode: Option<String>,
}

#[derive(Clone)]
pub struct Reporter {
    signer: Option<Arc<sentinel_crypto::evidence::Signer>>,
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
                    let public_token_limit =
                        lower == "max_completion_tokens" && value.as_u64().is_some();
                    let private = lower.contains("password")
                        || lower.contains("secret")
                        || (lower.contains("token") && !public_token_limit)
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

fn public_rationale(value: &str, event: &Value) -> String {
    let lower = value.to_ascii_lowercase();
    if [
        "authorization:",
        "authorization=",
        "bearer ",
        "api_key=",
        "api-key:",
        "password=",
        "password:",
        "secret=",
        "token=",
        "cookie:",
        "sk-proj-",
        "sk-ant-",
        "-----begin",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return "[redacted: explanation contains credential-like text]".into();
    }
    let mut output = bound(value, 600);
    // A model can echo untrusted evidence. Do not expose fields that the report
    // otherwise excludes, even through a valid model explanation.
    for (candidate, minimum) in [
        (&event["user"], 1),
        (&event["raw"], 4),
        (&event["http"]["path"], 4),
        (&event["http"]["user_agent"], 4),
        (&event["domain"], 4),
    ] {
        if let Some(text) = candidate.as_str().filter(|text| text.len() >= minimum) {
            output = output.replace(text, "[redacted]");
        }
    }
    bound(&output, 600)
}

fn observe_ai(state: &mut State, record: &Value, now: u64, limit: usize) {
    let incident_id = field(record, "incident_id", 128);
    let existing = incident_id.as_ref().and_then(|id| {
        state
            .ai_recent
            .iter()
            .position(|result| result.incident_id.as_ref() == Some(id))
    });
    let verdict = serde_json::to_string(&record["verdict"])
        .ok()
        .and_then(|text| Verdict::parse(&text).ok());
    let valid = verdict.is_some();
    let was_valid = existing.is_some_and(|index| state.ai_recent[index].verdict.is_some());
    if valid && !was_valid {
        state.triage_completed = state.triage_completed.saturating_add(1);
    }
    let status = if valid {
        "triaged".to_owned()
    } else {
        field(record, "status", 32)
            .filter(|status| status != "triaged")
            .unwrap_or_else(|| "invalid_verdict".into())
    };
    if !valid && existing.is_none() && !matches!(status.as_str(), "queued" | "pending" | "running")
    {
        state.triage_failed = state.triage_failed.saturating_add(1);
    }
    if was_valid {
        // Redelivery must not replace a committed decision or turn a completed
        // incident into a second completion. The original disposition remains.
        return;
    }
    let model = verdict
        .as_ref()
        .and_then(|value| serde_json::to_value(value).ok());
    let model = model.as_ref().unwrap_or(&Value::Null);
    let event = &record["event"];
    let result = AiActivity {
        enforcement_epoch: state.enforcement_epoch,
        observed_ms: now,
        incident_id,
        source: field(event, "src", 64).or_else(|| field(&record["decision"], "target", 64)),
        service: field(event, "service", 32),
        provider: field(record, "provider", 64),
        model: field(record, "model", 128),
        method: field(record, "method", 32),
        status,
        attempts: record["attempts"].as_u64().unwrap_or(0),
        verdict: field(model, "verdict", 32),
        category: field(model, "category", 32),
        confidence: model["confidence"].as_f64(),
        recommendation: field(model, "recommend", 32),
        rationale: model["rationale"]
            .as_str()
            .map(|value| public_rationale(value, event)),
        proposed_action: field(&record["decision"], "action", 32),
        committed_action: None,
        proposal_id: None,
        applied: None,
    };
    if let Some(index) = existing {
        state.ai_recent.remove(index);
    }
    if state.ai_recent.len() == limit {
        state.ai_recent.pop_front();
    }
    state.ai_recent.push_back(result);
}

fn observe_ai_commit(state: &mut State, record: &Value) {
    let Some(id) = record["incident_id"].as_str() else {
        return;
    };
    let epoch = state.enforcement_epoch;
    if let Some(result) = state.ai_recent.iter_mut().find(|result| {
        result.enforcement_epoch == epoch && result.incident_id.as_deref() == Some(id)
    }) {
        result.committed_action = field(&record["decision"], "action", 32);
        result.proposal_id = record["decision"]["proposal_id"].as_u64();
        if let Some(receipt) = state.enforcement_receipts.iter().rev().find(|receipt| {
            Some(receipt.proposal_id) == result.proposal_id
                && Some(&receipt.target) == result.source.as_ref()
        }) {
            result.applied = Some(receipt.applied);
        }
    }
}

fn observe_enforcement_receipt(state: &mut State, record: &Value, limit: usize) {
    let (Some(proposal_id), Some(target), Some(applied)) = (
        record["proposal_id"].as_u64(),
        field(record, "target", 64),
        record["applied"].as_bool(),
    ) else {
        return;
    };
    for result in &mut state.ai_recent {
        if result.enforcement_epoch == state.enforcement_epoch
            && result.proposal_id == Some(proposal_id)
            && result.source.as_ref() == Some(&target)
        {
            result.applied = Some(applied);
        }
    }
    if state.enforcement_receipts.len() == limit {
        state.enforcement_receipts.pop_front();
    }
    state.enforcement_receipts.push_back(EnforcementReceipt {
        proposal_id,
        target,
        applied,
    });
}

fn ai_snapshot(state: &State, max_recent: usize) -> Value {
    let configuration = state
        .components
        .get("configuration")
        .unwrap_or(&Value::Null);
    let triage = state.components.get("triage").unwrap_or(&Value::Null);
    let configured_enabled = triage["enabled"]
        .as_bool()
        .or_else(|| configuration["triage"].as_bool())
        .or_else(|| {
            configuration["triage"]
                .as_str()
                .map(|value| value == "enabled")
        });
    let explicit_status = triage["status"].as_str();
    let enabled = configured_enabled.or_else(|| (!triage.is_null()).then_some(true));
    let pending = triage["pending"].as_u64().unwrap_or(0);
    let status = if explicit_status == Some("disabled") {
        "disabled"
    } else if matches!(explicit_status, Some("setup_required" | "not_configured")) {
        "not_configured"
    } else if matches!(
        explicit_status,
        Some("unavailable" | "error" | "failed" | "degraded")
    ) {
        "unavailable"
    } else if enabled == Some(false) {
        "disabled"
    } else if pending > 0 || explicit_status == Some("pending") {
        "pending"
    } else if enabled != Some(true) {
        "not_configured"
    } else if matches!(explicit_status, Some("ready" | "active")) {
        "ready"
    } else {
        "configured"
    };
    let mut snapshot = json!({
        "enabled":enabled,"status":status,
        "provider":field(triage,"provider",64).or_else(|| field(configuration,"ai_provider",64)),
        "model":field(triage,"model",128).or_else(|| field(configuration,"ai_model",128)),
        "pending":pending,"model_calls":triage["model_calls"].as_u64().unwrap_or(0),
        "analysis_attempts":triage["model_calls"].as_u64().unwrap_or(0),
        "completed_verdicts":state.triage_completed,"failed_results":state.triage_failed,
        "retries":triage["retries"].as_u64().unwrap_or(0),
        "invalid_verdicts":triage["invalid_verdicts"].as_u64().unwrap_or(0),
        "recent":state.ai_recent.iter().rev().collect::<Vec<_>>(),
        "retention":{"max_recent":max_recent,"duplicate_scope":"Retained incident IDs; eviction bounds memory."},
        "scope":"Actual received model results, separate from policy decisions and confirmed enforcement. Model-reported confidence is not measured accuracy.",
        "model_calls_scope":"Incident analysis attempts, not upstream HTTP requests; an attempt can use agent and generation calls."
    });
    for (name, field) in [
        ("provider_requests_today", "daily_requests"),
        ("daily_limit", "daily_limit"),
        ("max_completion_tokens", "max_completion_tokens"),
    ] {
        if let Some(count) = triage["provider_usage"][field].as_u64() {
            snapshot[name] = count.into();
        }
    }
    snapshot
}

impl Reporter {
    pub fn new(max_recent: usize) -> Self {
        Self {
            signer: None,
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
            // Policy proposal IDs restart from zero in each daemon process.
            // Old receipts must never confirm new requests or vice versa.
            state.enforcement_epoch = state.enforcement_epoch.saturating_add(1);
            state.enforcement_receipts.clear();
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
            observe_enforcement_receipt(&mut state, record, self.max_recent.min(256));
        } else if kind == "triage_enforcement" {
            observe_ai_commit(&mut state, record);
        } else if matches!(
            kind.as_str(),
            "triage" | "incident_verdict" | "triage_completed"
        ) {
            observe_ai(&mut state, record, now, self.max_recent.min(256));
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
        let mut components = state.components.clone();
        if let Some(tls) = components
            .get("fleet_tls")
            .filter(|v| v["hybrid"].is_boolean())
        {
            let hybrid = tls["hybrid"] == true;
            let enforced = hybrid && tls["enforced"] == true;
            if let Some(pqc) = components
                .get_mut("pqc")
                .filter(|v| v["readiness"].is_object())
            {
                let r = &mut pqc["readiness"];
                r["score"] = json!(if enforced {
                    100
                } else if hybrid {
                    50
                } else {
                    0
                });
                r["negotiated"] = json!(true);
                r["enforced"] = json!(enforced);
            }
        }
        json!({
            "schema_version":1,"mode":mode,"started_ms":state.started_ms,"updated_ms":state.updated_ms,
            "generated_ms":unix_ms(),"records":state.records,"events":state.events,
            "enforcement":{"applied":state.enforcement_applied,"failed":state.enforcement_failed},
            "triage_completed":state.triage_completed,"feed_updates":state.feed_updates,"fleet_records":state.fleet_records,
            "sensors":state.sensors.values().collect::<Vec<_>>(),"actions":state.actions,"rules":state.rules,
            "top_sources":sources,"counter_overflow_events":state.counters_overflow,
            "recent":state.recent.iter().rev().collect::<Vec<_>>(),"components":components,"environment":state.environment,
            "ai":ai_snapshot(&state,self.max_recent.min(256)),
            "retention":{"max_recent":self.max_recent,"max_ai_recent":self.max_recent.min(256),"max_counter_keys":MAX_KEYS},
            "scope":"Observed activity. Proposed actions are distinct from successful enforcement. Source IPs do not establish a person's identity."
            ,"record_scope":"In-process observations or verified journal replay; persistence and overload loss are reported separately."
        })
    }

    pub fn signed_snapshot(&self) -> Result<Value> {
        sentinel_crypto::evidence::inline(self.snapshot(), self.signer.as_deref())
    }
    pub fn html(&self) -> String {
        render_html(&self.snapshot())
    }

    pub fn set_signer(&mut self, key: &Path) -> Result<()> {
        self.signer = Some(Arc::new(sentinel_crypto::evidence::Signer::load(key)?));
        Ok(())
    }

    pub fn export(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        let mut snapshot = self.snapshot();
        let ephemeral;
        let signer = if let Some(key) = &self.signer {
            key.as_ref()
        } else {
            let marker = dir.join("session.pub");
            ensure!(
                marker.exists() || !dir.join("activity.json.sig").exists(),
                "refusing to replace pinned report without key"
            );
            ephemeral = sentinel_crypto::evidence::Signer::ephemeral()?;
            private_write(&marker, ephemeral.public().as_bytes())?;
            snapshot["signer_scope"] = json!("ephemeral_unpinned");
            &ephemeral
        };
        if self.signer.is_some() && dir.join("session.pub").try_exists()? {
            fs::remove_file(dir.join("session.pub"))?;
        }
        let json = serde_json::to_vec_pretty(&snapshot)?;
        let html = render_html(&snapshot);
        for (name, bytes) in [
            ("activity.json", json.as_slice()),
            ("activity.html", html.as_bytes()),
        ] {
            let signature = dir.join(format!("{name}.sig"));
            private_write(&signature, &serde_json::to_vec(&signer.sign(bytes)?)?)?;
            private_write(&dir.join(name), bytes)?;
        }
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

fn ai_disposition(result: &Value) -> String {
    if let Some(applied) = result["applied"].as_bool() {
        return if applied {
            "Confirmed firewall block"
        } else {
            "Enforcement failed"
        }
        .into();
    }
    match result["committed_action"].as_str() {
        Some("block") => "Committed block request; enforcement not confirmed".into(),
        Some("would_block") => "Dry-run policy: would block".into(),
        Some(action) => format!("Policy recheck: {}", bound(action, 32)),
        None => match result["proposed_action"].as_str() {
            Some("block") => "Proposed block; enforcement not confirmed".into(),
            Some("would_block") => "Dry-run proposal: would block".into(),
            Some("notify") => "Notification proposed".into(),
            Some("ignore") => "No new action proposed".into(),
            Some(action) => format!("Proposed {}", bound(action, 32)),
            None => "No policy disposition recorded".into(),
        },
    }
}

fn render_ai(ai: &Value) -> String {
    let status = ai["status"].as_str().unwrap_or("not_configured");
    let (status_label, detail) = match status {
        "disabled" => ("AI disabled", "Model analysis is disabled in the current configuration. Historical results may still appear below."),
        "unavailable" => ("AI backend unavailable", "Model analysis is unavailable or degraded. Independent deterministic detection continues; inspect component health for recovery."),
        "pending" => ("Analysis pending", "Awaiting a successful model verdict; admitted incidents may be queued or being analyzed. Pending status is not a completed model analysis."),
        "ready" => ("AI connected", "The configured AI backend is ready. Received model results appear below; independent local policy controls enforcement."),
        "configured" => ("AI configured", "Waiting for a model result or backend readiness status. Configuration alone does not establish successful inference."),
        _ => ("AI setup required", "Configure SynapCores and an AI model to enable automatic triage. No model verdict is implied by ordinary detector activity."),
    };
    let label = |value: &Value| escape_html(value.as_str().unwrap_or("not recorded"));
    let mut rows = String::new();
    for result in ai["recent"].as_array().into_iter().flatten().take(256) {
        let confidence = result["confidence"]
            .as_f64()
            .filter(|confidence| confidence.is_finite() && (0.0..=1.0).contains(confidence))
            .map_or("—".into(), |confidence| {
                format!("{:.1}% model-reported", confidence * 100.0)
            });
        let explanation = result["rationale"]
            .as_str()
            .unwrap_or("No valid model explanation recorded.");
        rows.push_str(&format!(
            "<tr><td>{}<small>{}</small></td><td>{}<small>{}</small></td><td>{}<small>{} · {}</small></td><td><strong>{}</strong><small>{} · {}</small><small>Recommendation: {}</small></td><td>{}</td><td class=\"ai-rationale\">{}</td></tr>",
            result["observed_ms"].as_u64().unwrap_or(0), label(&result["status"]),
            label(&result["source"]), label(&result["service"]),
            label(&result["model"]), label(&result["provider"]), label(&result["method"]),
            label(&result["verdict"]), label(&result["category"]), confidence,
            label(&result["recommendation"]), escape_html(&ai_disposition(result)), escape_html(explanation)
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"6\">No model results have been received. Detector findings and generated fixture labels are not AI verdicts.</td></tr>");
    }
    let provider_requests =
        ai["provider_requests_today"]
            .as_u64()
            .map_or("not recorded".into(), |count| {
                match ai["daily_limit"].as_u64() {
                    Some(limit) => format!("{count} / {limit}"),
                    None => count.to_string(),
                }
            });
    let output_cap = ai["max_completion_tokens"]
        .as_u64()
        .map_or("not recorded".into(), |count| count.to_string());
    format!(
        r#"<section id="ai" aria-labelledby="ai-title"><div class="section-heading"><h2 id="ai-title">AI incident analysis</h2><p>Actual model results and independent policy dispositions</p></div><div class="ai-summary"><strong class="ai-status">{status_label}</strong><span>Provider: {provider}</span><span>Model: {model}</span><span>Pending: {pending}</span><span>Analysis attempts: {calls}</span><span>Provider requests today (UTC): {provider_requests}</span><span>Generated-token cap per request: {output_cap}</span><span>Valid verdicts: {completed}</span><span>Failed results: {failed}</span></div><p class="section-note">{detail} Analysis attempts and upstream requests are different counters. Request/token limits are not a monetary spend guarantee. Confidence is reported by the model; it is not measured accuracy. Model explanations are untrusted text, not executable instructions.</p><div class="scroll"><table class="ai-results"><thead><tr><th>Time (Unix ms)</th><th>Source / service</th><th>Model / provider / method</th><th>Model assessment</th><th>Local policy / enforcement</th><th>Model explanation</th></tr></thead><tbody>{rows}</tbody></table></div></section>"#,
        provider = label(&ai["provider"]),
        model = label(&ai["model"]),
        pending = ai["pending"].as_u64().unwrap_or(0),
        calls = ai["model_calls"].as_u64().unwrap_or(0),
        completed = ai["completed_verdicts"].as_u64().unwrap_or(0),
        failed = ai["failed_results"].as_u64().unwrap_or(0)
    )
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
    let mut pqc = pqc::render(
        &snapshot["components"]["pqc"],
        &snapshot["components"]["fleet_tls"],
    );
    pqc.push_str(&pqc::fleet(&snapshot["components"]["fleet_posture"]));
    let ai = render_ai(&snapshot["ai"]);
    format!(
        r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="{CSP}"><meta http-equiv="refresh" content="15"><title>SynapCores Sentinel | Activity</title><style>{REPORT_CSS}</style></head><body><main id="overview">
<header class="masthead"><a class="brand-logo" href="#overview" aria-label="SynapCores Sentinel overview"><img src="{LOGO_DATA_URL}" alt="SynapCores logo" width="100" height="134"></a><div class="brand-copy"><p class="eyebrow">SynapCores · Security operations</p><h1>SynapCores <span>Sentinel</span></h1><p class="tagline">Know your environment. Observe the signals. Respond with evidence.</p></div><div class="console-meta"><strong>LOCAL CONSOLE</strong><small>Read only · refreshes every 15s</small></div></header>
<nav class="navigation" aria-label="Report sections"><a href="#overview">Overview</a><a href="#sensors">Sensors</a><a href="#ai">AI analysis</a><a href="#pqc">Quantum readiness</a><a href="#activity">Activity</a><a href="#environment">Environment</a><a href="/api/report">JSON report</a></nav>
<div class="mode-banner"><strong>{mode_label}</strong><span>Read only · refreshes every 15 seconds</span></div>
<div class="cards" aria-label="Activity summary"><div class="card">Observed events<strong>{events}</strong><small>Across registered sensors</small></div><div class="card">Applied blocks<strong>{applied}</strong><small>Confirmed enforcement</small></div><div class="card">Enforcement failures<strong>{failed}</strong><small>Responses requiring attention</small></div><div class="card">Triaged incidents<strong>{triaged}</strong><small>Model results recorded</small></div><div class="card">Feed updates<strong>{feeds}</strong><small>Intelligence refresh activity</small></div><div class="card">Audit losses<strong>{audit_losses}</strong><small>Evidence loss accounting</small></div></div>
<section id="sensors" aria-labelledby="sensors-title"><div class="section-heading"><h2 id="sensors-title">Sensors</h2><p>Health and activity from each observation source</p></div><div class="scroll"><table><thead><tr><th>Sensor</th><th>State</th><th>Events</th><th>Errors</th><th>Last seen (Unix ms)</th></tr></thead><tbody>{sensors}</tbody></table></div></section>
{ai}
{pqc}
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

    fn ai_record(id: &str, rationale: &str) -> Value {
        json!({
            "type":"triage","incident_id":id,"decision_stage":"proposal",
            "provider":"openai","model":"frontier-test-model","method":"agent_run",
            "status":"triaged","attempts":1,
            "event":{"src":"198.51.100.7","service":"ssh"},
            "verdict":{"verdict":"malicious","confidence":0.91,"category":"brute_force",
                "recommend":"extend","ttl_secs":600,"rationale":rationale},
            "decision":{"action":"block","target":"198.51.100.7","proposal_id":null}
        })
    }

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

    #[test]
    fn ai_counts_only_valid_verdicts_and_correlates_confirmed_enforcement() {
        let reporter = Reporter::new(20);
        reporter.observe(&json!({"type":"triage","incident_id":"failed","status":"needs_human","method":"none","verdict":null}));
        reporter.observe(&json!({"type":"triage_completed","incident_id":"invalid","verdict":{"confidence":2.0}}));
        reporter.observe(&ai_record(
            "successful",
            "Repeated failures require investigation.",
        ));
        reporter.observe(&ai_record(
            "successful",
            "Duplicate delivery must not count twice.",
        ));
        reporter.observe(&json!({"type":"triage_enforcement","incident_id":"successful","decision":{"action":"block","proposal_id":77}}));
        let snapshot = reporter.snapshot();
        assert_eq!(snapshot["triage_completed"], 1);
        assert_eq!(snapshot["ai"]["completed_verdicts"], 1);
        assert_eq!(snapshot["ai"]["failed_results"], 2);
        assert_eq!(snapshot["ai"]["recent"][0]["committed_action"], "block");
        assert!(snapshot["ai"]["recent"][0]["applied"].is_null());
        assert!(reporter.html().contains("enforcement not confirmed"));
        reporter.observe(
            &json!({"type":"enforcement","target":"198.51.100.8","proposal_id":77,"applied":true}),
        );
        assert!(reporter.snapshot()["ai"]["recent"][0]["applied"].is_null());
        reporter.observe(
            &json!({"type":"enforcement","target":"198.51.100.7","proposal_id":77,"applied":true}),
        );
        assert_eq!(reporter.snapshot()["ai"]["recent"][0]["applied"], true);
        assert!(reporter.html().contains("Confirmed firewall block"));
        reporter.observe(&ai_record("successful", "Another duplicate."));
        assert_eq!(reporter.snapshot()["triage_completed"], 1);
        assert_eq!(reporter.snapshot()["ai"]["recent"][0]["applied"], true);

        // Receipts may precede the committed-triage audit item on another task.
        reporter.observe(&ai_record("out-of-order", "A second incident."));
        reporter.observe(
            &json!({"type":"enforcement","target":"198.51.100.7","proposal_id":78,"applied":false}),
        );
        reporter.observe(&json!({"type":"triage_enforcement","incident_id":"out-of-order","decision":{"action":"block","proposal_id":78}}));
        assert_eq!(reporter.snapshot()["ai"]["recent"][0]["applied"], false);
        assert!(reporter.html().contains("Enforcement failed"));
    }

    #[test]
    fn ai_history_is_bounded_and_survives_unrelated_activity() {
        let reporter = Reporter::new(4);
        for n in 0..30 {
            reporter.observe(&ai_record(
                &format!("incident-{n}"),
                "Bounded model result.",
            ));
            reporter.observe(&json!({"type":"enforcement","target":"198.51.100.7","proposal_id":n,"applied":false}));
        }
        for _ in 0..100 {
            reporter.observe(&json!({"type":"event","event":{"sensor":"busy-sensor"}}));
        }
        let snapshot = reporter.snapshot();
        assert_eq!(snapshot["ai"]["recent"].as_array().unwrap().len(), 4);
        assert_eq!(snapshot["ai"]["recent"][0]["incident_id"], "incident-29");
        assert_eq!(snapshot["recent"][0]["kind"], "event");
        assert_eq!(snapshot["triage_completed"], 30);
        assert_eq!(snapshot["retention"]["max_ai_recent"], 4);
        assert_eq!(reporter.state.lock().unwrap().enforcement_receipts.len(), 4);
    }

    #[test]
    fn ai_receipts_cannot_cross_daemon_restarts_with_reused_proposal_ids() {
        let reporter = Reporter::new(20);
        reporter.observe(&json!({"type":"startup","mode":"enforce"}));
        reporter.observe(&ai_record("before-restart", "Earlier process result."));
        reporter.observe(&json!({"type":"triage_enforcement","incident_id":"before-restart","decision":{"action":"block","proposal_id":1}}));
        reporter.observe(
            &json!({"type":"enforcement","target":"198.51.100.7","proposal_id":1,"applied":true}),
        );
        assert_eq!(reporter.snapshot()["ai"]["recent"][0]["applied"], true);
        reporter.observe(&json!({"type":"startup","mode":"enforce"}));
        reporter.observe(&ai_record("after-restart", "New process result."));
        reporter.observe(&json!({"type":"triage_enforcement","incident_id":"after-restart","decision":{"action":"block","proposal_id":1}}));
        let snapshot = reporter.snapshot();
        assert!(snapshot["ai"]["recent"][0]["applied"].is_null());
        assert_eq!(snapshot["ai"]["recent"][1]["applied"], true);
        reporter.observe(
            &json!({"type":"enforcement","target":"198.51.100.7","proposal_id":1,"applied":false}),
        );
        let snapshot = reporter.snapshot();
        assert_eq!(snapshot["ai"]["recent"][0]["applied"], false);
        assert_eq!(snapshot["ai"]["recent"][1]["applied"], true);
        assert!(!snapshot.to_string().contains("enforcement_epoch"));
    }

    #[test]
    fn ai_explanations_are_validated_redacted_and_html_escaped() {
        let reporter = Reporter::new(20);
        let mut record = ai_record("escaped", "<script>alert(1)</script> private-user RAW-PRIVATE /private/path PRIVATE-AGENT private.invalid");
        record["event"] = json!({"src":"198.51.100.7","service":"ssh","user":"private-user","raw":"RAW-PRIVATE","domain":"private.invalid","http":{"path":"/private/path","user_agent":"PRIVATE-AGENT"}});
        record["provider"] = json!("<img src=x onerror=alert(1)>");
        reporter.observe(&record);
        let snapshot = reporter.snapshot().to_string();
        for private in [
            "private-user",
            "RAW-PRIVATE",
            "/private/path",
            "PRIVATE-AGENT",
            "private.invalid",
        ] {
            assert!(!snapshot.contains(private), "leaked {private}");
        }
        let html = reporter.html();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("model-reported"));
        assert!(html.contains("not measured accuracy"));
        reporter.observe(&ai_record(
            "credential",
            "The request carried password=DO-NOT-DISPLAY.",
        ));
        assert!(!reporter.snapshot().to_string().contains("DO-NOT-DISPLAY"));
        assert!(reporter.html().contains("credential-like text"));

        let mut invalid = ai_record("invalid", "INVALID-EXPLANATION");
        invalid["verdict"]["unexpected"] = json!("UNTRUSTED-EXTRA");
        reporter.observe(&invalid);
        assert!(!reporter
            .snapshot()
            .to_string()
            .contains("INVALID-EXPLANATION"));
        assert!(!reporter.snapshot().to_string().contains("UNTRUSTED-EXTRA"));
    }

    #[test]
    fn ai_states_do_not_claim_inference_from_configuration_or_pending_work() {
        let reporter = Reporter::new(20);
        assert_eq!(reporter.snapshot()["ai"]["status"], "not_configured");
        reporter
            .set_component(
                "configuration",
                json!({"triage":"enabled","ai_provider":"openai","ai_model":"configured-model"}),
            )
            .unwrap();
        assert_eq!(reporter.snapshot()["ai"]["status"], "configured");
        assert_eq!(reporter.snapshot()["ai"]["completed_verdicts"], 0);
        assert!(reporter
            .html()
            .contains("Configuration alone does not establish successful inference"));
        reporter
            .set_component(
                "triage",
                json!({"enabled":true,"pending":2,"model_calls":1}),
            )
            .unwrap();
        assert_eq!(reporter.snapshot()["ai"]["status"], "pending");
        reporter
            .set_component(
                "triage",
                json!({"enabled":true,"status":"unavailable","pending":2,"token":"PRIVATE-TOKEN"}),
            )
            .unwrap();
        assert_eq!(reporter.snapshot()["ai"]["status"], "unavailable");
        assert!(reporter.html().contains("AI backend unavailable"));
        assert!(!reporter.snapshot().to_string().contains("PRIVATE-TOKEN"));
        reporter
            .set_component("triage", json!({"enabled":false,"status":"disabled"}))
            .unwrap();
        assert_eq!(reporter.snapshot()["ai"]["status"], "disabled");
        assert!(reporter.html().contains("AI disabled"));

        // Setup can intentionally pause the runtime while preserving a failed
        // requested-AI status. Do not disguise that failure as an opt-out.
        reporter
            .set_component(
                "configuration",
                json!({"triage":"disabled: configure an authenticated SynapCores backend"}),
            )
            .unwrap();
        reporter
            .set_component(
                "triage",
                json!({"status":"unavailable","provider":"openai"}),
            )
            .unwrap();
        assert_eq!(reporter.snapshot()["ai"]["status"], "unavailable");
        reporter
            .set_component("triage", json!({"status":"setup_required"}))
            .unwrap();
        assert_eq!(reporter.snapshot()["ai"]["status"], "not_configured");
    }

    #[test]
    fn ai_provider_budget_is_distinct_from_worker_attempts_and_unknown_is_not_zero() {
        let reporter = Reporter::new(20);
        reporter.set_component("triage", json!({
            "enabled":true,"status":"ready","model_calls":8,
            "provider_usage":{"daily_requests":96,"daily_limit":100,"max_completion_tokens":2048,
                "api_key":"PRIVATE-CREDENTIAL","token":"PRIVATE-CREDENTIAL"}
        })).unwrap();
        let snapshot = reporter.snapshot();
        assert_eq!(snapshot["ai"]["model_calls"], 8);
        assert_eq!(snapshot["ai"]["analysis_attempts"], 8);
        assert_eq!(snapshot["ai"]["provider_requests_today"], 96);
        assert_eq!(snapshot["ai"]["daily_limit"], 100);
        assert_eq!(snapshot["ai"]["max_completion_tokens"], 2048);
        let html = reporter.html();
        assert!(html.contains("Analysis attempts: 8"));
        assert!(html.contains("Provider requests today (UTC): 96 / 100"));
        assert!(html.contains("Generated-token cap per request: 2048"));
        assert!(html.contains("not a monetary spend guarantee"));
        assert!(!snapshot.to_string().contains("PRIVATE-CREDENTIAL"));

        reporter
            .set_component(
                "triage",
                json!({"enabled":true,"model_calls":8,
            "provider_usage":{"max_completion_tokens":"PRIVATE-CREDENTIAL"}}),
            )
            .unwrap();
        let snapshot = reporter.snapshot();
        assert!(snapshot["ai"].get("provider_requests_today").is_none());
        assert!(snapshot["ai"].get("daily_limit").is_none());
        assert!(snapshot["ai"].get("max_completion_tokens").is_none());
        assert!(reporter
            .html()
            .contains("Provider requests today (UTC): not recorded"));
        assert!(!snapshot.to_string().contains("PRIVATE-CREDENTIAL"));
    }
}

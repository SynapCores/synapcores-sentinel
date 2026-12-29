#![forbid(unsafe_code)]
mod pqc;
use anyhow::{ensure, Context, Result};
use clap::Parser;
use sentinel_core::{canonical_ip, unix_ms, ActionKind, Config, Event, FleetRole, Mode};
use sentinel_detect::{Detector, Policy};
use sentinel_enforce::BlockRequest;
use sentinel_report::Reporter;
use sentinel_store::{AuditLog, SynapClient};
use sentineld::{bootstrap, response_policy};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(
    version,
    about = "Defensive log detection and bounded passive honeypots"
)]
struct Args {
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    no_prompt: bool,
    #[arg(long)]
    operator_user: Option<String>,
    #[arg(long)]
    synapcores_url: Option<String>,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long)]
    triage_model: Option<String>,
    /// Set up a private SynapCores instance with OpenAI triage using this raw key file.
    #[arg(long, conflicts_with_all = ["synapcores_url", "token_file", "without_ai"])]
    ai_key_file: Option<PathBuf>,
    /// Optional qualified SynapCores portable binary; otherwise download the pinned release.
    #[arg(long)]
    synapcores_bin: Option<PathBuf>,
    #[arg(long)]
    without_ai: bool,
    #[arg(long)]
    check_config: bool,
}

#[derive(serde::Deserialize)]
struct CommittedTriage {
    incident_id: String,
    incident_created_ms: u64,
    event: Event,
    verdict: sentinel_core::Verdict,
    #[serde(default)]
    finding: sentinel_core::Finding,
}

#[derive(Clone)]
struct AuditBus {
    tx: mpsc::Sender<Value>,
    stats: Arc<Stats>,
    reporter: Reporter,
}
impl AuditBus {
    fn record(&self, mut value: Value) -> bool {
        self.reporter.observe(&value);
        if serde_json::to_vec(&value).map_or(true, |bytes| {
            bytes.len() > sentinel_store::MAX_RECORD_BYTES - 1024
        }) {
            self.stats.audit_dropped.fetch_add(1, Ordering::Relaxed);
            value = json!({"type":"audit_record_rejected","original_type":value["type"].as_str().map(sentinel_core::BoundedStr::<64>::new),"reason":"record exceeds bounded audit admission size; neighboring records are retained"});
        }
        self.stats.audit_queue_depth.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(value).is_err() {
            self.stats.audit_queue_depth.fetch_sub(1, Ordering::Relaxed);
            self.stats.audit_dropped.fetch_add(1, Ordering::Relaxed);
            false
        } else {
            true
        }
    }
}

#[derive(Default)]
struct Stats {
    events: AtomicU64,
    would_blocks: AtomicU64,
    block_proposals: AtomicU64,
    blocks_applied: AtomicU64,
    enforcement_errors: AtomicU64,
    audit_dropped: AtomicU64,
    audit_errors: AtomicU64,
    audit_queue_depth: AtomicU64,
    audit_bytes: AtomicU64,
    audit_records: AtomicU64,
    outbox_pending: AtomicU64,
    synced: AtomicU64,
    sync_errors: AtomicU64,
    detector_sources: AtomicU64,
}

fn metrics(stats: &Stats, hp: &[Arc<sentinel_honeypot::HoneypotStats>]) -> String {
    let mut body = String::new();
    for (name, value) in [
        ("events_total", stats.events.load(Ordering::Relaxed)),
        (
            "would_blocks_total",
            stats.would_blocks.load(Ordering::Relaxed),
        ),
        (
            "block_proposals_total",
            stats.block_proposals.load(Ordering::Relaxed),
        ),
        (
            "blocks_applied_total",
            stats.blocks_applied.load(Ordering::Relaxed),
        ),
        (
            "enforcement_errors_total",
            stats.enforcement_errors.load(Ordering::Relaxed),
        ),
        (
            "audit_dropped_total",
            stats.audit_dropped.load(Ordering::Relaxed),
        ),
        (
            "audit_errors_total",
            stats.audit_errors.load(Ordering::Relaxed),
        ),
        (
            "audit_queue_depth",
            stats.audit_queue_depth.load(Ordering::Relaxed),
        ),
        ("audit_bytes", stats.audit_bytes.load(Ordering::Relaxed)),
        ("audit_records", stats.audit_records.load(Ordering::Relaxed)),
        (
            "outbox_pending",
            stats.outbox_pending.load(Ordering::Relaxed),
        ),
        (
            "synapcores_synced_total",
            stats.synced.load(Ordering::Relaxed),
        ),
        (
            "synapcores_errors_total",
            stats.sync_errors.load(Ordering::Relaxed),
        ),
        (
            "detector_sources",
            stats.detector_sources.load(Ordering::Relaxed),
        ),
        (
            "honeypot_accepted_total",
            hp.iter().map(|s| s.accepted.load(Ordering::Relaxed)).sum(),
        ),
        (
            "honeypot_capacity_refused_total",
            hp.iter()
                .map(|s| s.refused_capacity.load(Ordering::Relaxed))
                .sum(),
        ),
        (
            "honeypot_events_dropped_total",
            hp.iter()
                .map(|s| s.events_dropped.load(Ordering::Relaxed))
                .sum(),
        ),
        (
            "honeypot_timeouts_total",
            hp.iter().map(|s| s.timed_out.load(Ordering::Relaxed)).sum(),
        ),
        (
            "honeypot_oversized_total",
            hp.iter().map(|s| s.oversized.load(Ordering::Relaxed)).sum(),
        ),
        (
            "honeypot_rate_refused_total",
            hp.iter()
                .map(|s| s.refused_rate_limit.load(Ordering::Relaxed))
                .sum(),
        ),
        (
            "honeypot_source_cache_refused_total",
            hp.iter()
                .map(|s| s.refused_source_cache.load(Ordering::Relaxed))
                .sum(),
        ),
        (
            "honeypot_active_connections",
            hp.iter()
                .map(|s| s.active_connections.load(Ordering::Relaxed))
                .sum(),
        ),
        (
            "honeypot_peak_connections_sum_upper_bound",
            hp.iter()
                .map(|s| s.peak_connections.load(Ordering::Relaxed))
                .sum(),
        ),
        (
            "honeypot_tracked_sources",
            hp.iter()
                .map(|s| s.tracked_sources.load(Ordering::Relaxed))
                .max()
                .unwrap_or(0),
        ),
    ] {
        body.push_str(&format!("sentinel_{name} {value}\n"));
    }
    body
}

async fn serve_metrics(
    listener: TcpListener,
    stats: Arc<Stats>,
    hp: Vec<Arc<sentinel_honeypot::HoneypotStats>>,
    reporter: Reporter,
    reporting: bool,
    shutdown: CancellationToken,
) -> Result<()> {
    let local_address = listener.local_addr()?;
    loop {
        let (mut stream, _) = tokio::select! { _=shutdown.cancelled()=>return Ok(()), accepted=listener.accept()=>accepted? };
        let stats = &stats;
        let hp = &hp;
        tokio::select! {
            _=shutdown.cancelled()=>return Ok(()),
            _=tokio::time::timeout(Duration::from_secs(1), async {
                let mut bytes=Vec::with_capacity(1024);let mut chunk=[0u8;512];
                while !bytes.windows(4).any(|w|w==b"\r\n\r\n")&&bytes.len()<4096 {let capacity=(4096-bytes.len()).min(chunk.len());let count=stream.read(&mut chunk[..capacity]).await?;if count==0{break;}bytes.extend_from_slice(&chunk[..count]);}
                let request=std::str::from_utf8(&bytes).unwrap_or("");
                let (status,kind,body)=if !sentineld::http_guard::trusted_request(request,local_address) {(403,"text/plain","untrusted request host\n".into())}
                    else if request.starts_with("GET /metrics ") {(200,"text/plain; version=0.0.4",metrics(stats,hp))}
                    else if request.starts_with("GET /healthz ") {(200,"text/plain","ready\n".to_owned())}
                    else if reporting&&(request.starts_with("GET /report ")||request.starts_with("GET / ")) {(200,"text/html; charset=utf-8",reporter.html())}
                    else if reporting&&request.starts_with("GET /api/report ") {(200,"application/json",serde_json::to_string(&reporter.signed_snapshot()?)?)}
                    else {(404,"text/plain","not found\n".to_owned())};
                let response=format!("HTTP/1.1 {status} OK\r\nContent-Type: {kind}\r\nContent-Security-Policy: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",sentinel_report::CSP,body.len());
                stream.write_all(response.as_bytes()).await?;
                Ok::<(),anyhow::Error>(())
            })=>{}
        }
    }
}

async fn optional_component<F>(
    name: &'static str,
    work: F,
    reporter: Reporter,
    bus: AuditBus,
    cancel: CancellationToken,
) -> Result<()>
where
    F: std::future::Future<Output = Result<()>>,
{
    let result = work.await;
    if !cancel.is_cancelled() {
        let error = result
            .err()
            .map(|e| e.to_string())
            .unwrap_or_else(|| "worker stopped unexpectedly".into());
        reporter.sensor_health(name, "failed", Some(&error));
        let _=reporter.set_component(&format!("{name}_failure"),json!({"status":"failed","error":error,"recovery":"correct the reported condition and restart this component/daemon; deterministic detection remains active"}));
        bus.record(json!({"type":"component_error","component":name,"error":error}));
        cancel.cancelled().await;
    }
    Ok(())
}

async fn replicate(
    audit: Arc<Mutex<AuditLog>>,
    client: SynapClient,
    stats: Arc<Stats>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut initialized = false;
    let mut backoff = 1;
    loop {
        tokio::select! { _=shutdown.cancelled()=>return Ok(()), _=tokio::time::sleep(Duration::from_secs(backoff))=>{} }
        let result: Result<()> = async {
            if !initialized { client.ensure_schema().await?; initialized=true; }
            let log=audit.clone();
            let batch=tokio::task::spawn_blocking(move || log.lock().map_err(|_| anyhow::anyhow!("audit lock poisoned"))?.pending_batch(32)).await??;
            for entry in batch {
                tokio::select! { _=shutdown.cancelled()=>return Ok(()), result=client.write_entry(&entry)=>result? }
                let log=audit.clone(); let sequence=entry.seq;
                let pending=tokio::task::spawn_blocking(move || {
                    let mut log=log.lock().map_err(|_| anyhow::anyhow!("audit lock poisoned"))?;
                    log.acknowledge(sequence)?;
                    Ok::<_,anyhow::Error>(log.pending_count())
                }).await??;
                stats.synced.fetch_add(1,Ordering::Relaxed);
                stats.outbox_pending.store(pending,Ordering::Relaxed);
            }
            Ok(())
        }.await;
        match result {
            Ok(()) => backoff = 1,
            Err(error) => {
                stats.sync_errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error,"SynapCores unavailable; evidence remains in local outbox");
                backoff = (backoff * 2).min(30);
            }
        }
    }
}

fn dispatch(
    policy: &mut Policy,
    decision: &mut sentinel_core::Decision,
    tx: &mpsc::Sender<(u64, BlockRequest)>,
    stats: &Stats,
) {
    match decision.action {
        ActionKind::WouldBlock => {
            stats.would_blocks.fetch_add(1, Ordering::Relaxed);
        }
        ActionKind::Block => {
            stats.block_proposals.fetch_add(1, Ordering::Relaxed);
            if let (Some(target), Some(id)) = (decision.target, decision.proposal_id) {
                if tx
                    .try_send((
                        id,
                        BlockRequest {
                            target,
                            ttl_secs: decision.ttl_secs,
                        },
                    ))
                    .is_err()
                {
                    policy.enforcement_failed(target, id);
                    stats.enforcement_errors.fetch_add(1, Ordering::Relaxed);
                    decision.action = ActionKind::Refused;
                    decision.reason = "enforcement queue full".into();
                }
            }
        }
        _ => {}
    }
}

fn runtime_snapshot(stats: &Stats, hp: &[Arc<sentinel_honeypot::HoneypotStats>]) -> Value {
    let values: serde_json::Map<String, Value> = metrics(stats, hp)
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(' ')?;
            Some((name.to_owned(), json!(value.parse::<u64>().ok()?)))
        })
        .collect();
    Value::Object(values)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args = Args::parse();
    if args.check_config {
        let cfg = Config::load(
            args.config
                .unwrap_or_else(|| "config/sentineld.toml".into()),
        )?;
        bootstrap::validate_features(&cfg)?;
        println!("configuration valid; mode={:?}", cfg.mode);
        return Ok(());
    }
    let automatic = args.config.is_none();
    let mut boot = bootstrap::prepare(
        args.config,
        args.state_dir,
        args.no_prompt,
        args.operator_user,
    )
    .await?;
    let manual_backend = args.synapcores_url.is_some() || args.token_file.is_some();
    if manual_backend && boot.config.managed_backend.enabled {
        // Derived local endpoints and trust files belong to the owned runtime;
        // an explicit external backend must not inherit those credentials.
        boot.config.synapcores = None;
        boot.config.managed_backend.enabled = false;
    }
    bootstrap::configure_ai_setup(
        &mut boot,
        args.ai_key_file,
        args.synapcores_bin,
        args.triage_model.clone(),
        args.no_prompt || manual_backend,
        args.without_ai,
        automatic,
    )?;
    if manual_backend
        || (!args.without_ai && !boot.config.managed_backend.enabled && args.triage_model.is_some())
    {
        bootstrap::configure_backend(
            &mut boot,
            args.synapcores_url,
            args.token_file,
            args.triage_model,
            automatic,
        )?;
    }
    if args.without_ai {
        boot.config.triage.enabled = false;
        if automatic {
            bootstrap::replace_config(&boot.config_path, &boot.config)?;
        }
    }
    let mut config = boot.config;
    let requested_ai = config.triage.enabled;
    let mut managed_backend = None;
    let mut provider_bridge = None;
    let mut setup_error = None;
    if config.managed_backend.enabled {
        let mut runtime_config = config.managed_backend.clone();
        let setup = async {
            if runtime_config.provider == "openai" {
                let bridge = Arc::new(
                    sentineld::openai_compat::OpenAiCompat::start(
                        runtime_config
                            .api_key_file
                            .as_deref()
                            .context("private provider key file required")?,
                        &runtime_config.model,
                        &config.state_dir,
                    )
                    .await?,
                );
                runtime_config.provider_base_url = Some(bridge.base_url());
                runtime_config.api_key_file = Some(bridge.credential_file());
                provider_bridge = Some(bridge);
            }
            let backend = Arc::new(
                sentineld::managed_backend::ManagedBackend::start(
                    &runtime_config,
                    &config.state_dir,
                )
                .await?,
            );
            config.synapcores = Some(backend.backend_config());
            managed_backend = Some(backend);
            Ok::<(), anyhow::Error>(())
        }
        .await;
        if let Err(error) = setup {
            tracing::warn!(%error, "AI setup unavailable; deterministic protection remains active");
            setup_error = Some("Managed SynapCores or provider setup failed; inspect the private setup log and retry. Deterministic protection remains active.".to_owned());
            config.synapcores = None;
            config.triage.enabled = false;
            provider_bridge = None;
        } else if automatic {
            bootstrap::replace_config(&boot.config_path, &config)?;
        }
    }
    ensure!(
        config.mode != Mode::Enforce || cfg!(target_os = "linux"),
        "enforcement requires Linux"
    );
    let client = config
        .synapcores
        .as_ref()
        .map(SynapClient::new)
        .transpose()?;
    let honeypots = sentinel_honeypot::bind_all(&config.honeypots).await?;
    let metrics_listener = TcpListener::bind(config.metrics_bind)
        .await
        .context("binding monitoring endpoint")?;
    let audit = AuditLog::open(&config.state_dir, config.max_spool_bytes)?;
    let mut reporter = Reporter::from_audit(
        &config.state_dir.join("audit.jsonl"),
        config.reporting.max_recent,
    )?;
    if let Some(key) = &config.fleet.evidence_key {
        reporter.set_signer(key)?;
    }
    let ai_provider = if config.managed_backend.enabled {
        config.managed_backend.provider.clone()
    } else {
        "synapcores".to_owned()
    };
    let ai_model = config
        .triage
        .model
        .clone()
        .unwrap_or_else(|| "backend_default".into());
    reporter.set_component("triage", json!({"provider":ai_provider,"model":ai_model,
        "status":if setup_error.is_some(){"unavailable"}else if config.triage.enabled{"pending"}else if automatic&&!args.without_ai{"setup_required"}else{"disabled"},
        "message":setup_error.as_deref().unwrap_or(if requested_ai{"Awaiting a successful typed model verdict"}else{"Run sentineld --ai-key-file /private/path/to/openai.key to configure SynapCores and AI"}),
        "auto_block":config.triage.auto_block}))?;
    let mut dispositions = if config.triage.enabled {
        sentineld::dispositions::Dispositions::recover(
            &config.state_dir.join("audit.jsonl"),
            config.triage.max_pending.saturating_mul(8).min(32768),
            config.triage.max_incident_age_secs,
            unix_ms(),
        )?
    } else {
        sentineld::dispositions::Dispositions::new(1, config.triage.max_incident_age_secs)
    };
    let pqc_config = config.discovery.clone();
    let fleet_certs: Vec<_> = [config.fleet.cert_file.clone(), config.fleet.ca_file.clone()]
        .into_iter()
        .flatten()
        .filter(|_| config.fleet.enabled)
        .collect();
    reporter.set_component("configuration",json!({"path":boot.config_path,"mode":config.mode,"triage":if config.triage.enabled{"enabled"}else{"disabled: configure an authenticated SynapCores backend"},"fleet":if config.fleet.enabled{"enabled"}else{"standalone: enroll with sentinelctl fleet init"}}))?;
    if let Some(first) = &boot.discovery {
        reporter.set_environment(json!({"scan":first.report,"lockdown":first.plan}))?;
    }
    let stats = Arc::new(Stats::default());
    stats
        .audit_bytes
        .store(audit.summary().bytes, Ordering::Relaxed);
    stats
        .audit_records
        .store(audit.summary().records, Ordering::Relaxed);
    stats
        .outbox_pending
        .store(audit.pending_count(), Ordering::Relaxed);
    let audit = Arc::new(Mutex::new(audit));
    let shutdown = CancellationToken::new();
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(config.queue_capacity);
    let (audit_tx, mut audit_rx) = mpsc::channel::<Value>(config.queue_capacity);
    let bus = AuditBus {
        tx: audit_tx,
        stats: stats.clone(),
        reporter: reporter.clone(),
    };
    let (enforce_tx, mut enforce_rx) = mpsc::channel::<(u64, BlockRequest)>(256);
    let (result_tx, mut result_rx) = mpsc::channel::<(IpAddr, u64, bool)>(256);
    let (committed_triage_tx, mut committed_triage_rx) =
        mpsc::channel::<CommittedTriage>(config.triage.max_pending.max(16));
    let (intel_tx, mut intel_rx) = mpsc::channel::<sentinel_intel::IntelUpdate>(16);
    let (triage_tx, mut triage_rx) =
        mpsc::channel::<sentinel_triage::TriageResult>(config.triage.queue_capacity);
    let (fleet_tx, mut fleet_rx) = mpsc::channel::<sentinel_fleet::SignedRecommendation>(256);
    let (component_tx, mut component_rx) = mpsc::channel::<Value>(64);
    let mut intel_allowlist = config.allowlist.clone();
    intel_allowlist.extend(config.shared_sources.iter().copied());
    let mut detector_intel = config.intel.clone();
    if config.mode == Mode::Enforce {
        detector_intel.feeds.retain(|feed| !feed.kernel);
    }
    let (intel, intel_worker) =
        sentinel_intel::IntelWorker::open(&detector_intel, &intel_allowlist, &config.state_dir)?;
    let (triage_publisher, mut triage_worker) = if config.triage.enabled {
        let (publisher, mut worker) =
            sentinel_triage::TriageWorker::open(&config.triage, &config.state_dir)?;
        worker.recover_audit(
            &config.state_dir.join("audit.jsonl"),
            config.policy.triage_score,
        )?;
        (Some(publisher), Some(worker))
    } else {
        (None, None)
    };
    let hub = if config.fleet.enabled && config.fleet.role == FleetRole::Hub {
        Some(sentinel_fleet::bind_hub(&config.fleet, &config.state_dir).await?)
    } else {
        None
    };
    let tls_evidence = hub.as_ref().map(|h| h.tls_evidence());
    let hub_handle = hub.as_ref().map(|hub| hub.handle());
    let fleet_stats = Arc::new(sentinel_fleet::FleetStats::default());
    let writer_log = audit.clone();
    let writer_stats = stats.clone();
    let writer_triage = triage_publisher.clone();
    let writer = tokio::task::spawn_blocking(move || {
        while let Some(record) = audit_rx.blocking_recv() {
            let mut batch = vec![record];
            while batch.len() < 64 {
                match audit_rx.try_recv() {
                    Ok(record) => batch.push(record),
                    Err(_) => break,
                }
            }
            let count = batch.len() as u64;
            let result = writer_log
                .lock()
                .map_err(|_| anyhow::anyhow!("audit lock poisoned"))
                .and_then(|mut log| {
                    let committed = log.append_batch(batch)?;
                    writer_stats
                        .audit_bytes
                        .store(log.summary().bytes, Ordering::Relaxed);
                    writer_stats
                        .audit_records
                        .store(log.summary().records, Ordering::Relaxed);
                    writer_stats
                        .outbox_pending
                        .store(log.pending_count(), Ordering::Relaxed);
                    if let Some(publisher) = &writer_triage {
                        for entry in committed {
                            if entry.payload["type"] == "triage" {
                                if let Ok(decision)=serde_json::from_value::<sentinel_core::Decision>(entry.payload["decision"].clone()) {
                                    if matches!(decision.action,ActionKind::Block|ActionKind::WouldBlock)&&serde_json::from_value::<CommittedTriage>(entry.payload.clone()).is_ok_and(|context| committed_triage_tx.try_send(context).is_err()) {
                                        writer_stats.enforcement_errors.fetch_add(1,Ordering::Relaxed);
                                        tracing::error!("committed triage response queue full; no automatic action taken");
                                    }
                                }
                                if let Some(id) = entry.payload["incident_id"].as_str() {
                                    publisher.acknowledge(id);
                                }
                            }
                        }
                    }
                    Ok(())
                });
            if let Err(error) = result {
                let previous = writer_stats
                    .audit_errors
                    .fetch_add(count, Ordering::Relaxed);
                if previous == 0 || previous / 1000 != (previous + count) / 1000 {
                    tracing::error!(%error,errors=previous+count,"audit persistence failure");
                }
            }
            writer_stats
                .audit_queue_depth
                .fetch_sub(count, Ordering::Relaxed);
        }
    });
    let mut tasks = JoinSet::new();
    let hp_stats: Vec<_> = honeypots.iter().map(|hp| hp.stats()).collect();
    for (index, hp) in honeypots.into_iter().enumerate() {
        let name = format!("honeypot:{}", config.honeypots[index].name);
        reporter.register_sensor(&name);
        reporter.sensor_health(&name, "listening", None);
        tracing::info!(address=%hp.local_addr(),"honeypot listening");
        let tx = event_tx.clone();
        let cancel = shutdown.clone();
        tasks.spawn(async move { hp.run(tx, cancel).await });
    }
    for sensor in config.sensors.clone() {
        tasks.spawn(sentineld::sensor_instances::run(
            sensor,
            event_tx.clone(),
            reporter.clone(),
            shutdown.clone(),
        ));
    }
    tasks.spawn(serve_metrics(
        metrics_listener,
        stats.clone(),
        hp_stats.clone(),
        reporter.clone(),
        config.reporting.enabled,
        shutdown.clone(),
    ));
    if let Some(client) = client.clone() {
        tasks.spawn(replicate(
            audit.clone(),
            client,
            stats.clone(),
            shutdown.clone(),
        ));
    }
    if config.intel.enabled {
        tasks.spawn(optional_component(
            "intel",
            intel_worker.run(intel_tx, shutdown.clone()),
            reporter.clone(),
            bus.clone(),
            shutdown.clone(),
        ));
    }
    if let Some(worker) = triage_worker.take() {
        tasks.spawn(optional_component(
            "triage",
            worker.run(
                client.clone().context("triage backend")?,
                triage_tx,
                shutdown.clone(),
            ),
            reporter.clone(),
            bus.clone(),
            shutdown.clone(),
        ));
    }
    if let Some(hub) = hub {
        tracing::info!(address=%hub.local_addr()?,"fleet hub listening with mutual TLS");
        tasks.spawn(optional_component(
            "fleet_hub",
            hub.run(shutdown.clone()),
            reporter.clone(),
            bus.clone(),
            shutdown.clone(),
        ));
    }
    if config.fleet.enabled && config.fleet.role == FleetRole::Agent {
        tasks.spawn(optional_component(
            "fleet_agent",
            sentinel_fleet::run_agent(
                config.fleet.clone(),
                config.state_dir.clone(),
                config.state_dir.join("audit.jsonl"),
                fleet_tx,
                fleet_stats.clone(),
                shutdown.clone(),
            ),
            reporter.clone(),
            bus.clone(),
            shutdown.clone(),
        ));
    }
    let monitor = reporter.clone();
    let runtime_stats = stats.clone();
    let hp = hp_stats.clone();
    let intel_monitor = intel.clone();
    let triage_stats = triage_publisher.as_ref().map(|p| p.stats());
    let backend_monitor = managed_backend.clone();
    let bridge_monitor = provider_bridge.clone();
    let monitor_provider = ai_provider.clone();
    let monitor_model = ai_model.clone();
    let fleet_monitor = fleet_stats.clone();
    let cancel = shutdown.clone();
    let report_dir = config.state_dir.join("reports");
    let reporting = config.reporting.clone();
    let pq_alerts = component_tx.clone();
    let monitor_task = async move {
        let mut last_downgrades = 0;
        let mut last_refusals = 0;
        let mut last_bursts = 0;
        let mut last_restrictions = 0;
        let mut interval =
            tokio::time::interval(Duration::from_secs(reporting.export_interval_secs));
        let mut day = None;
        loop {
            tokio::select! {_=cancel.cancelled()=>return Ok(()),_=interval.tick()=>{}}
            monitor.set_component("runtime", runtime_snapshot(&runtime_stats, &hp))?;
            monitor.set_component("intel", json!(intel_monitor.statuses()))?;
            if let Some(stats) = &triage_stats {
                let mut snapshot = stats.snapshot();
                snapshot["provider"] = json!(monitor_provider);
                snapshot["model"] = json!(monitor_model);
                snapshot["status"] =
                    json!(if snapshot["valid_verdicts"].as_u64().unwrap_or(0) == 0 {
                        if snapshot["invalid_verdicts"].as_u64().unwrap_or(0) > 0 {
                            "unavailable"
                        } else {
                            "pending"
                        }
                    } else if snapshot["invalid_verdicts"].as_u64().unwrap_or(0) > 0 {
                        "degraded"
                    } else {
                        "ready"
                    });
                if let Some(bridge) = &bridge_monitor {
                    let provider = bridge.status();
                    if provider["status"] == "unavailable" {
                        snapshot["status"] = json!("unavailable");
                    }
                    snapshot["provider_usage"] = provider;
                }
                if let Some(backend) = &backend_monitor {
                    let backend_status = backend.status();
                    if backend_status["status"] == "unavailable" {
                        snapshot["status"] = json!("unavailable");
                    }
                    monitor.set_component("managed_backend", backend_status)?;
                }
                monitor.set_component("triage", snapshot)?;
            }
            monitor.set_component("fleet_agent", fleet_monitor.snapshot())?;
            if let Some(tls) = &tls_evidence {
                let mut snapshot = tls.borrow().clone();
                let downgrades = snapshot["downgrades"].as_u64().unwrap_or(0);
                let refusals = snapshot["refusals"].as_u64().unwrap_or(0);
                if let Some(h) = &hub_handle {
                    monitor.set_component("fleet_posture", h.posture(&snapshot, 112 * 1024)?)?;
                }
                for (kind,count,previous,reason) in [
                    ("handshake_burst",snapshot["bursts"].as_u64().unwrap_or(0),&mut last_bursts,"Authenticated connection rate exceeded the observation threshold."),
                    ("policy_restricted",snapshot["restrictions"].as_u64().unwrap_or(0),&mut last_restrictions,"Signed policy restricted access to policy retrieval."),
                    ("pq_downgrade",downgrades,&mut last_downgrades,"Classical exchange observed. Upgrade peers and require hybrid KEX."),
                    ("fleet_tls_refused",refusals,&mut last_refusals,"TLS failed. Check protocol, hybrid support and enrollment before changing policy.")
                ]{
                    if count>*previous && pq_alerts.try_send(json!({"type":"pqc_alert","finding":kind,"count":count-*previous,"action":"notify","reason":reason})).is_ok(){*previous=count;}
                }
                if let Some(peers) = snapshot["peers"].as_object_mut() {
                    let count = peers.len();
                    let mut remaining = 112 * 1024usize;
                    peers.retain(|id, peer| {
                        let size = id.len()
                            + 4
                            + serde_json::to_vec(peer).map_or(usize::MAX / 2, |v| v.len());
                        if size > remaining {
                            return false;
                        }
                        remaining -= size;
                        true
                    });
                    let omitted = count - peers.len();
                    if omitted > 0 {
                        snapshot["omitted_peers"] = json!(omitted);
                    }
                }
                monitor.set_component("fleet_tls", snapshot)?;
            }
            if let Some(hub) = &hub_handle {
                let mut snapshot = serde_json::to_value(hub.snapshot()?)?;
                let total = snapshot["hosts"].as_array().map_or(0, Vec::len);
                snapshot["hosts_total"] = json!(total);
                snapshot["hosts_truncated"] = json!(total > 32);
                if let Some(hosts) = snapshot["hosts"].as_array_mut() {
                    hosts.truncate(32);
                }
                monitor.set_component("fleet_hub", snapshot)?;
            }
            if reporting.enabled {
                let report = monitor.clone();
                let dir = report_dir.clone();
                tokio::task::spawn_blocking(move || report.export(&dir)).await??;
                let current = unix_ms() / 86400000;
                if day != Some(current) {
                    let report = monitor.clone();
                    let dir = report_dir.join(format!("daily-{current}"));
                    tokio::task::spawn_blocking(move || report.export(&dir)).await??;
                    day = Some(current);
                }
            }
        }
    };
    tasks.spawn(optional_component(
        "reporting",
        monitor_task,
        reporter.clone(),
        bus.clone(),
        shutdown.clone(),
    ));
    if config.discovery.enabled {
        let state = config.state_dir.clone();
        let period = config.discovery.rescan_secs;
        let pqc_reporter = reporter.clone();
        let tx = component_tx.clone();
        let cancel = shutdown.clone();
        let share =
            config.fleet.enabled && config.fleet.share_pqc && config.fleet.role == FleetRole::Agent;
        let pq_events = component_tx.clone();
        // Probes may time out. Keep startup and other sensors independent.
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    scan = pqc::refresh(&pqc_reporter, &fleet_certs, &pqc_config) => {
                        if share && scan["observed_ms"].is_number(){
                            let _=pq_events.try_send(json!({"type":"pqc_posture","summary":sentinel_fleet::posture::project(&scan)}));
                        }
                        for alert in pqc::alerts(&scan){let _=pq_events.try_send(alert);}
                    }
                }
                tokio::select! {
                    _ = cancel.cancelled() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(period)) => {}
                }
            }
        });
        let cancel = shutdown.clone();
        tasks.spawn(async move{loop {tokio::select!{_=cancel.cancelled()=>return Ok(()),_=tokio::time::sleep(Duration::from_secs(period))=>{}}
            match sentinel_discovery::load_or_scan(&sentinel_discovery::ScanOptions{state_dir:state.clone(),..Default::default()}).await {
                Ok(first)=>{let _=tx.try_send(json!({"type":"environment_scan","environment":{"scan":first.report,"lockdown":first.plan},"changed":first.changed}));}
                Err(e)=>{let _=tx.try_send(json!({"type":"component_error","component":"discovery","error":e.to_string()}));}
            }
        }});
    }
    if config.intel.enabled && config.mode == Mode::Enforce {
        let socket = config.enforcer_socket.clone();
        let monitor = reporter.clone();
        let cancel = shutdown.clone();
        tasks.spawn(async move {loop {
            tokio::select!{_=cancel.cancelled()=>return Ok(()),_=tokio::time::sleep(Duration::from_secs(5))=>{}}
            match sentinel_enforce::request_feed_status(&socket).await {
                Ok(reply)=>{let _=monitor.set_component("kernel_feeds",reply.data.unwrap_or_else(||json!({"status":reply.reason,"available":reply.applied})));}
                Err(error)=>{let _=monitor.set_component("kernel_feeds",json!({"status":"unavailable","error":error.to_string()}));}
            }
        }});
    }
    let cancel = shutdown.clone();
    let results_bus = bus.clone();
    let socket = config.enforcer_socket.clone();
    tasks.spawn(async move{loop{
        let (id,command)=tokio::select!{_=cancel.cancelled()=>return Ok(()),cmd=enforce_rx.recv()=>match cmd{Some(c)=>c,None=>return Ok(())}};
        let target=command.target;let result=sentinel_enforce::request(&socket,command).await;let applied=result.as_ref().is_ok_and(|r|r.applied);
        if applied{results_bus.stats.blocks_applied.fetch_add(1,Ordering::Relaxed);}else{results_bus.stats.enforcement_errors.fetch_add(1,Ordering::Relaxed);}
        let reason=match result{Ok(r)=>r.reason,Err(e)=>e.to_string()};results_bus.record(json!({"type":"enforcement","target":target,"proposal_id":id,"applied":applied,"reason":reason}));
        tokio::select!{_=cancel.cancelled()=>return Ok(()),_=result_tx.send((target,id,applied))=>{}}
    }});
    // Retain a sender for an idle monitoring-only or fleet-hub process.
    let _event_keepalive = event_tx;
    let signal = shutdown.clone();
    tokio::spawn(async move {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM");
        tokio::select! {_=tokio::signal::ctrl_c()=>{},_=term.recv()=>{}}
        signal.cancel();
    });
    let mut detector = Detector::new(&config);
    let mut policy = Policy::new(&config);
    let started = Instant::now();
    let mut verified: HashMap<IpAddr, (Event, u64)> = HashMap::new();
    let mut shared: HashMap<IpAddr, sentinel_fleet::SignedRecommendation> = HashMap::new();
    bus.record(json!({"type":"startup","mode":config.mode,"version":env!("CARGO_PKG_VERSION"),"discovery":boot.discovery.as_ref().map(|r|json!({"findings":r.report.findings.len(),"plan_id":r.plan.id,"plan_status":r.plan.status}))}));
    tracing::info!(mode=?config.mode,monitor=%format!("http://{}/report",config.metrics_bind),config=%boot.config_path.display(),"sentineld ready");
    let outcome = loop {
        tokio::select! {
            biased;
            _=shutdown.cancelled()=>break Ok(()),
            task=tasks.join_next(),if !tasks.is_empty()=>{match task{Some(Ok(Ok(())))=>break Err(anyhow::anyhow!("background task exited")),Some(Ok(Err(e)))=>break Err(e),Some(Err(e))=>break Err(e.into()),None=>{}}},
            Some((target,id,applied))=result_rx.recv()=>{if applied{policy.enforcement_succeeded(target,id);}else{policy.enforcement_failed(target,id);}},
            Some(context)=committed_triage_rx.recv()=>{
                let mut decision=if context.finding.score.max(context.finding.risk)<config.policy.triage_score {sentinel_core::Decision{action:ActionKind::Notify,target:context.event.src,ttl_secs:0,proposal_id:None,reason:"sampled observation has no qualifying deterministic evidence; AI cannot authorize enforcement".into()}}else{response_policy::triage(&mut policy,&context.event,&context.verdict,context.incident_created_ms,&config.triage,unix_ms(),started.elapsed().as_secs())};
                dispatch(&mut policy,&mut decision,&enforce_tx,&stats);
                bus.record(json!({"type":"triage_enforcement","incident_id":context.incident_id,"decision":decision}));
            },
        Some(update)=intel_rx.recv()=>{
            if let Err(error)=reporter.set_component("intel",json!(update.feeds)){tracing::warn!(%error,"feed report summary exceeded bound");}
            for feed in &update.feeds {bus.record(json!({"type":"feed_update","generation":update.generation,"feed":feed,"kernel_entries":update.kernel_entries.len()}));}
        },
            Some(mut record)=component_rx.recv()=>{
                if record["type"]=="pqc_alert" {
                    let incident=sentinel_triage::pqc_incident(record["finding"].as_str().unwrap_or("unknown"),record["count"].as_u64().unwrap_or(1));
                    record["guidance"]=json!(incident.context);
                    record["decision"]=json!(policy.decide(&incident.event,&incident.finding,started.elapsed().as_secs()));
                    if let Some(triage)=&triage_publisher{record["queued"]=json!(triage.try_enqueue(incident));}
                }
                if record["type"]=="environment_scan" {
                    if let Err(error)=reporter.set_environment(record["environment"].clone()){tracing::warn!(%error,"environment report projection failed");}
                    bus.record(json!({"type":"environment_scan","changed":record["changed"],"findings":record["environment"]["scan"]["findings"].as_array().map(Vec::len),"plan_id":record["environment"]["lockdown"]["id"]}));
                } else {bus.record(record);}
            },
            Some(result)=triage_rx.recv()=>{
                use sentineld::dispositions::Admission;
                let admission=dispositions.admit(&result.incident.id,result.incident.created_ms,unix_ms());
                let handled=matches!(admission,Admission::New|Admission::Duplicate);
                let decision=if admission!=Admission::New {
                    sentinel_core::Decision{action:if admission==Admission::Duplicate{ActionKind::Ignore}else{ActionKind::Notify},target:result.incident.event.src,ttl_secs:0,proposal_id:None,reason:format!("triage disposition {admission:?}: no repeated enforcement")}
                }else if result.incident.finding.score.max(result.incident.finding.risk)<config.policy.triage_score {sentinel_core::Decision{action:ActionKind::Notify,target:result.incident.event.src,ttl_secs:0,proposal_id:None,reason:"sampled observation: AI review only; no enforcement authority".into()}}
                else if let Some(verdict)=&result.verdict{response_policy::triage(&mut Policy::new(&config),&result.incident.event,verdict,result.incident.created_ms,&config.triage,unix_ms(),started.elapsed().as_secs())}else{sentinel_core::Decision{action:ActionKind::Notify,target:result.incident.event.src,ttl_secs:0,proposal_id:None,reason:format!("triage {}: deterministic outcome retained",result.status)}};
                // A fresh policy validates the proposal without reserving live source
                // state or circuit budget. Recheck the live policy after fsync.
                bus.record(json!({"type":"triage","decision_stage":"proposal","incident_id":result.incident.id,"incident_created_ms":result.incident.created_ms,"event":result.incident.event,"finding":result.incident.finding,"provider":ai_provider,"model":ai_model,"handled_for_enforcement":handled,"status":result.status,"method":result.method,"attempts":result.attempts,"verdict":result.verdict,"error":result.error,"decision":decision}));
            },
            Some(suggestion)=fleet_rx.recv()=>{
                let now=unix_ms();let target=canonical_ip(suggestion.recommendation.target);
                let valid=config.fleet.recommendations_public_key.as_ref().is_some_and(|key|sentinel_fleet::verify_recommendation(&suggestion,key,now).is_ok());
                shared.retain(|_,r|r.recommendation.expires_ms>now);
                if valid&&(shared.len()<1024||shared.contains_key(&target)) {
                    shared.insert(target,suggestion.clone());
                    if config.fleet.allow_auto_block {if let Some((event,last))=verified.get(&target).filter(|(_,last)|now.saturating_sub(*last)<=300000){let _=last;let mut decision=policy.decide_external(event,suggestion.recommendation.ttl_secs,started.elapsed().as_secs(),"signed fleet recommendation with recent local TCP evidence");dispatch(&mut policy,&mut decision,&enforce_tx,&stats);bus.record(json!({"type":"fleet_decision","recommendation_id":suggestion.recommendation.id,"decision":decision}));}}
                }
                bus.record(json!({"type":"fleet_recommendation","target":target,"accepted":valid,"recommendation_id":suggestion.recommendation.id}));
            },
            Some(mut event)=event_rx.recv()=>{
                let now_ms=unix_ms();let now=started.elapsed().as_secs();stats.events.fetch_add(1,Ordering::Relaxed);
                let domain_hit=event.domain.as_ref().and_then(|domain|intel.match_domain(domain.as_str(),now_ms));
                if domain_hit.is_some(){event.kind=sentinel_core::EventKind::OutboundHit;}
                let mut finding=detector.evaluate(&event,now);
                if let Some(hit)=event.src.and_then(|src|intel.match_ip(src,now_ms)).or(domain_hit){finding.score=finding.score.saturating_add(hit.weight);finding.rules.push(format!("feed:{}",hit.feed));}
                if event.verified_src {if let Some(ip)=event.src.map(canonical_ip){if verified.len()>=config.policy.max_sources{verified.retain(|_,(_,ts)|now_ms.saturating_sub(*ts)<=300000);}
                if verified.len()<config.policy.max_sources||verified.contains_key(&ip){verified.insert(ip,(event.clone(),now_ms));}}}
                let mut decision=policy.decide(&event,&finding,now);
                if config.fleet.allow_auto_block&&event.verified_src {if let Some(suggestion)=event.src.map(canonical_ip).and_then(|ip|shared.get(&ip)).filter(|r|r.recommendation.expires_ms>now_ms){if !matches!(decision.action,ActionKind::Block|ActionKind::WouldBlock){decision=policy.decide_external(&event,suggestion.recommendation.ttl_secs,now,"signed fleet recommendation with current local TCP evidence");}}}
                dispatch(&mut policy,&mut decision,&enforce_tx,&stats);stats.detector_sources.store(detector.source_count() as u64,Ordering::Relaxed);
                if let Some(triage)=&triage_publisher{
                    let sample = config.triage.benign_sample_every>0 && finding.rules.is_empty() && stats.events.load(Ordering::Relaxed).saturating_sub(1)%config.triage.benign_sample_every==0;
                    let effective_score=finding.score.max(finding.risk);
                    let flagged = effective_score>=config.policy.triage_score && (effective_score<config.policy.block_score||config.triage.review_blocked);
                    if (flagged||sample)&&event.verified_src&&!event.src.is_some_and(|src|config.is_allowlisted(src)){
                        let mut incident=sentinel_triage::Incident::new(event.clone(),finding.clone());
                        incident.context=sentinel_core::BoundedStr::new(detector.evidence_summary(&event,now));
                        triage.try_enqueue(incident);
                    }
                }
                bus.record(json!({"type":"event","event":event,"finding":finding,"decision":decision}));
            }
        }
    };
    shutdown.cancel();
    if tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    while let Ok(event) = event_rx.try_recv() {
        stats.events.fetch_add(1, Ordering::Relaxed);
        let finding = detector.evaluate(&event, started.elapsed().as_secs());
        let mut decision = policy.decide(&event, &finding, started.elapsed().as_secs());
        if decision.action == ActionKind::Block {
            decision.action = ActionKind::Refused;
            decision.reason = "shutdown: observation retained without new enforcement".into();
        }
        let value = json!({"type":"event","event":event,"finding":finding,"decision":decision});
        reporter.observe(&value);
        stats.audit_queue_depth.fetch_add(1, Ordering::Relaxed);
        if bus.tx.send(value).await.is_err() {
            stats.audit_queue_depth.fetch_sub(1, Ordering::Relaxed);
            stats.audit_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    let final_record = json!({"type":"shutdown","events":stats.events.load(Ordering::Relaxed),"dropped":stats.audit_dropped.load(Ordering::Relaxed),"audit_errors":stats.audit_errors.load(Ordering::Relaxed)});
    reporter.observe(&final_record);
    stats.audit_queue_depth.fetch_add(1, Ordering::Relaxed);
    if bus.tx.send(final_record).await.is_err() {
        stats.audit_queue_depth.fetch_sub(1, Ordering::Relaxed);
    }
    drop(bus);
    writer.await?;
    reporter.set_component("runtime", runtime_snapshot(&stats, &hp_stats))?;
    if config.reporting.enabled {
        reporter.export(&config.state_dir.join("reports"))?;
    }
    tracing::info!(
        events = stats.events.load(Ordering::Relaxed),
        dropped = stats.audit_dropped.load(Ordering::Relaxed),
        "sentineld stopped"
    );
    if let Some(backend) = managed_backend {
        if let Ok(mut backend) = Arc::try_unwrap(backend) {
            backend.shutdown().await;
        }
    }
    drop(provider_bridge);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn oversized_audit_metadata_does_not_poison_neighboring_records() {
        let (tx, mut rx) = mpsc::channel(4);
        let stats = Arc::new(Stats::default());
        let bus = AuditBus {
            tx,
            stats: stats.clone(),
            reporter: Reporter::new(4),
        };
        assert!(bus.record(json!({"type":"component_update","data":"x".repeat(40000)})));
        assert!(bus.record(json!({"type":"security_action","target":"192.0.2.1"})));
        let first = rx.try_recv().unwrap();
        let second = rx.try_recv().unwrap();
        assert_eq!(first["type"], "audit_record_rejected");
        assert_eq!(second["type"], "security_action");
        assert_eq!(stats.audit_dropped.load(Ordering::Relaxed), 1);
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::open(&dir.path().join("state"), 65536).unwrap();
        assert_eq!(log.append_batch(vec![first, second]).unwrap().len(), 2);
    }
}

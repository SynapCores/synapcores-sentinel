use crate::{
    journal::{self, Heartbeat, Receipt, RecordBatch},
    policy::{self, Active, Envelope},
    private_file, validate_config, verify_recommendation, HubHandle, HubSnapshot,
    SignedRecommendation, GENESIS, MAX_BATCH,
};
use anyhow::{ensure, Context, Result};
use rustls::pki_types::pem::PemObject;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use sentinel_core::{unix_ms, FleetConfig, FleetPeerConfig, FleetPeerRole, FleetRole};
use sentinel_store::{AuditEntry, MAX_RECORD_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, Semaphore},
    task::JoinSet,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub struct FleetStats {
    pub records_sent: AtomicU64,
    pub errors: AtomicU64,
    pub heartbeat_ms: AtomicU64,
    pub pending: AtomicU64,
    pub policy_revision: AtomicU64,
    pub suggestions: AtomicU64,
    pub last_sync_ms: AtomicU64,
}
impl FleetStats {
    pub fn snapshot(&self) -> Value {
        json!({"policy_revision":self.policy_revision.load(Ordering::Relaxed),"records_sent":self.records_sent.load(Ordering::Relaxed),"errors":self.errors.load(Ordering::Relaxed),"heartbeat_ms":self.heartbeat_ms.load(Ordering::Relaxed),"pending":self.pending.load(Ordering::Relaxed),"suggestions":self.suggestions.load(Ordering::Relaxed),"last_sync_ms":self.last_sync_ms.load(Ordering::Relaxed)})
    }
}

#[derive(Default)]
struct Rates(HashMap<String, (u64, u32)>);
impl Rates {
    fn observe(&mut self, id: &str, ms: u64) -> u32 {
        let minute = ms / 60000;
        let bucket = self.0.entry(id.into()).or_default();
        if bucket.0 != minute {
            *bucket = (minute, 0);
        }
        bucket.1 = bucket.1.saturating_add(1);
        bucket.1
    }
}
pub struct BoundHub {
    active: Option<Arc<Active>>,
    state_dir: PathBuf,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    fingerprint: String,
    config: FleetConfig,
    handle: HubHandle,
    tls: tokio::sync::watch::Sender<Value>,
    evidence: Option<Arc<std::sync::Mutex<sentinel_crypto::evidence::Journal>>>,
}
impl BoundHub {
    /// Last successful handshake with a pinned peer, without peer identity or session secrets.
    pub fn tls_evidence(&self) -> tokio::sync::watch::Receiver<Value> {
        self.tls.subscribe()
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }
    pub fn handle(&self) -> HubHandle {
        self.handle.clone()
    }
    pub async fn run(self, shutdown: CancellationToken) -> Result<()> {
        let limit = Arc::new(Semaphore::new(32));
        let mut sessions = JoinSet::new();
        let rates = Arc::new(std::sync::Mutex::new(Rates::default()));
        let peers = Arc::new(pins(&self.config)?);
        let config = Arc::new(self.config.clone());
        let mut active = self.active;
        let mut acceptor = self.acceptor;
        let mut fingerprint = self.fingerprint;
        let mut refresh = tokio::time::interval(Duration::from_secs(2));
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _=shutdown.cancelled()=>break,
                Some(_)=sessions.join_next(),if !sessions.is_empty()=>{},
                _=refresh.tick(),if self.config.reload_identity || active.is_some()=>{
                    if active.is_some(){
                        let update=policy::candidate(&self.config,active.as_deref()).and_then(|next|{
                            if let Some(next)=next{
                                let identity=server_identity(&next.effective)?;
                                ensure!(identity_hash(&next.effective)?==fingerprint,"identity update pending");
                                next.save(&self.state_dir)?;
                                tracing::info!(revision=next.revision,"fleet policy activated");
                                acceptor=identity;
                                active=Some(Arc::new(next));
                            }
                            Ok(())
                        });
                        if let Err(error)=update{tracing::warn!(%error,"policy update rejected; keeping last verified revision");}
                    }
                    if !self.config.reload_identity {continue;}
                    let effective=active.as_ref().map_or(&self.config,|a|&a.effective);
                    match reload(effective,&fingerprint,||server_identity(effective)){
                        Ok(Some((next,digest)))=>{acceptor=next;fingerprint=digest;tracing::info!("fleet hub identity renewed");}
                        Ok(None)=>{}
                        Err(error)=>tracing::warn!(%error,"rejecting replacement hub identity"),
                    }
                }
                accepted=self.listener.accept()=>{
                    let(socket,_)=accepted?;let Ok(permit)=limit.clone().try_acquire_owned()else{continue;};
                    let rates=rates.clone();let evidence=self.evidence.clone();let active=active.clone();let policy=active.as_ref().map_or(&self.config,|a|&a.effective).pqc.clone();let tls=self.tls.clone();let server_pin=fingerprint.clone();let acceptor=acceptor.clone();let peers=peers.clone();let config=config.clone();let state=self.handle.clone();let max=self.config.max_body_bytes;
                    sessions.spawn(async move{let _permit=permit;let outcome=tokio::time::timeout(Duration::from_secs(10),async{
                        let mut stream=acceptor.accept(socket).await.inspect_err(|error|{
                            tracing::warn!(%error,"fleet TLS handshake refused");
                            tls.send_modify(|v|{
                                if v.is_null(){*v=json!({});}
                                v["refusals"]=json!(v["refusals"].as_u64().unwrap_or(0).saturating_add(1));
                                v["last_refused_ms"]=json!(unix_ms());
                            });
                        })?;
                        let cert=stream.get_ref().1.peer_certificates().and_then(|c|c.first()).context("fleet peer certificate absent")?;
                        let pin=hex::encode(Sha256::digest(cert.as_ref()));
                        // Consult the atomic trust file after mTLS so a just-renewed
                        // identity never races an interval-based pin cache.
                        let peers=if config.reload_identity {
                            check_lifetime(cert)?;
                            Arc::new(pins(&config).inspect_err(|error|tracing::error!(%error,"invalid renewal pins"))?)
                        }else{peers};
                        let peer=peers.get(&pin).context("unregistered fleet certificate")?;
                        let session=stream.get_ref().1;
                        let group=session.negotiated_key_exchange_group().map(|g|format!("{:?}",g.name()));
                        let hybrid=group.as_deref().is_some_and(|g|matches!(g.to_ascii_lowercase().as_str(),"x25519mlkem768"|"secp256r1mlkem768"));
                        if !hybrid {tracing::warn!(host=%peer.host_id,"pq_downgrade");}
                        if policy.compat_mode {tracing::warn!(host=%peer.host_id,"fleet compatibility policy active");}
                        let target_kex=active.as_ref().and_then(|a|group.as_deref().map(|g|a.kex_matches(g,peer.role==FleetPeerRole::Agent)));
                        let count=rates.lock().map_err(|_|anyhow::anyhow!("rate counter poisoned"))?.observe(&peer.host_id,unix_ms());
                        let limit=active.as_ref().and_then(|a|a.max_handshakes_per_minute);
                        let anomaly=count>limit.unwrap_or(240);
                        let policy_restricted=active.as_ref().is_some_and(|a|a.mode==policy::Mode::Enforce) && (target_kex!=Some(true) || (peer.role==FleetPeerRole::Agent && limit.is_some() && anomaly));
                        if policy_restricted{tracing::warn!(host=%peer.host_id,"outside signed transport policy; limiting access to policy retrieval");}
                        let sample=json!({
                            "handshakes_this_minute":count,"handshake_anomaly":anomaly,
                            "policy_restricted":policy_restricted,
                            "target_kex_match":target_kex,
                            "schema_version":2,"host":peer.host_id,"certificate_sha256":pin,"hub_certificate_sha256":server_pin,"method":"negotiated",
                            "observed_ms":unix_ms(),"protocol":session.protocol_version().map(|v|format!("{v:?}")),
                            "cipher_suite":session.negotiated_cipher_suite().map(|s|format!("{:?}",s.suite())),
                            "group":group,"key_exchange_group":group,"provider":sentinel_crypto::BACKEND,
                            "policy_revision":active.as_ref().map(|a|a.revision),"policy_mode":active.as_ref().map(|a|a.mode),"policy":policy,"hybrid":hybrid,"enforced":policy.hybrid_required && hybrid,
                            "finding":if hybrid{"hybrid_negotiated"}else{"pq_downgrade"},
                            "hndl":if hybrid{"hybrid_exchange"}else{"high"}
                        });
                        if let Some(log)=evidence{
                            let event=sample.clone();
                            tokio::task::spawn_blocking(move||log.lock().map_err(|_|anyhow::anyhow!("journal unavailable"))?.append(&event)).await??;
                        }
                        tls.send_modify(|v|{
                            if v.is_null(){*v=json!({});} let mut hosts=v["peers"].take();
                            let ack=hosts[&peer.host_id]["agent_revision"].clone();
                            hosts[&peer.host_id]=sample.clone();
                            if !ack.is_null(){hosts[&peer.host_id]["agent_revision"]=ack;}
                            let refusals=v["refusals"].clone();
                            let last=v["last_refused_ms"].clone();
                            let downgrades=v["downgrades"].as_u64().unwrap_or(0)+u64::from(!hybrid);
                            let bursts=v["bursts"].as_u64().unwrap_or_default()+u64::from(count==limit.unwrap_or(240)+1);
                            let restrictions=v["restrictions"].as_u64().unwrap_or_default()+u64::from(policy_restricted);
                            *v=sample;
                            v["bursts"]=json!(bursts);
                            v["restrictions"]=json!(restrictions);
                            v["peers"]=hosts;
                            v["refusals"]=refusals;
                            v["last_refused_ms"]=last;
                            v["downgrades"]=json!(downgrades);
                        });
                        serve_request(&mut stream,peer,state,max,&tls,active.as_deref(),policy_restricted).await
                    }).await;
                    if !matches!(outcome,Ok(Ok(()))){tracing::debug!("fleet connection refused or timed out");}
                    });
                }
            }
        }
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        Ok(())
    }
}

fn server_identity(config: &FleetConfig) -> Result<TlsAcceptor> {
    let ca = read_public(config.ca_file.as_deref().context("fleet CA missing")?)?;
    let cert = read_public(
        config
            .cert_file
            .as_deref()
            .context("fleet certificate missing")?,
    )?;
    if !config.pqc.compat_mode {
        sentinel_crypto::require_volatile(
            config.key_file.as_deref().context("fleet key required")?,
        )?;
    }
    let key = private_file(
        config.key_file.as_deref().context("fleet key missing")?,
        64 * 1024,
    )?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca) {
        roots.add(cert?)?;
    }
    ensure!(!roots.is_empty(), "fleet CA has no certificates");
    let provider = config.pqc.provider()?;
    if config.reload_identity {
        let certs = CertificateDer::pem_slice_iter(&cert).collect::<Result<Vec<_>, _>>()?;
        let leaf = certs.first().context("missing server leaf")?;
        check_lifetime(leaf)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &rustls::server::ParsedCertificate::try_from(leaf)?,
            &roots,
            &certs[1..],
            rustls::pki_types::UnixTime::now(),
            provider.signature_verification_algorithms.all,
        )?;
    }
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let certs = CertificateDer::pem_slice_iter(&cert)
        .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()?;
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_slice(&key)?;
    config.pqc.check_key(&key)?;
    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(server)))
}

fn identity_hash(config: &FleetConfig) -> Result<String> {
    let bytes = read_public(config.cert_file.as_deref().context("missing leaf")?)?;
    let leaf = CertificateDer::from_pem_slice(&bytes)?;
    Ok(hex::encode(Sha256::digest(leaf.as_ref())))
}

fn check_lifetime(leaf: &CertificateDer<'_>) -> Result<()> {
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|_| anyhow::anyhow!("invalid leaf"))?;
    let validity = cert.validity();
    ensure!(
        validity.is_valid()
            && (1..=86400)
                .contains(&(validity.not_after.timestamp() - validity.not_before.timestamp())),
        "managed identity must be current with lifetime <=24h"
    );
    Ok(())
}

fn reload<T>(
    cfg: &FleetConfig,
    current: &str,
    load: impl FnOnce() -> Result<T>,
) -> Result<Option<(T, String)>> {
    let digest = identity_hash(cfg)?;
    if current == digest {
        return Ok(None);
    }
    let next = load()?;
    ensure!(
        identity_hash(cfg)? == digest,
        "identity changed during reload"
    );
    Ok(Some((next, digest)))
}

// Only the configured host list grants roles. A pin file cannot create a peer.
fn pins(cfg: &FleetConfig) -> Result<HashMap<String, FleetPeerConfig>> {
    let Some(path) = &cfg.rotation_pins_file else {
        return Ok(cfg
            .peers
            .iter()
            .cloned()
            .map(|p| (p.cert_sha256.to_ascii_lowercase(), p))
            .collect());
    };
    let mut rotated: HashMap<String, Vec<String>> =
        serde_json::from_slice(&private_file(path, 2 * 1024 * 1024)?)?;
    let mut out = HashMap::new();
    for peer in &cfg.peers {
        let keys = rotated
            .remove(&peer.host_id)
            .context("missing managed peer")?;
        ensure!(keys.len() <= 16, "too many overlapping certificates");
        for id in keys {
            ensure!(
                id.len() == 64 && id.bytes().all(|x| x.is_ascii_hexdigit()),
                "invalid rotation fingerprint"
            );
            let id = id.to_ascii_lowercase();
            let mut entry = peer.clone();
            entry.cert_sha256 = id.clone();
            ensure!(out.insert(id, entry).is_none(), "ambiguous renewal pin");
        }
    }
    ensure!(rotated.is_empty(), "unregistered renewal identity");
    Ok(out)
}

pub async fn bind_hub(config: &FleetConfig, state_dir: &Path) -> Result<BoundHub> {
    validate_config(config)?;
    ensure!(
        config.enabled && config.role == FleetRole::Hub,
        "fleet hub role required"
    );
    pins(config)?;
    let fingerprint = identity_hash(config)?;
    let handle = journal::open(config, state_dir)?;
    let old = policy::cached(config, state_dir)?;
    let candidate = match policy::candidate(config, old.as_ref()) {
        Ok(next) => next,
        Err(error) if old.is_some() => {
            tracing::warn!(%error,"using cached signed policy");
            None
        }
        Err(error) => return Err(error),
    };
    let changed = candidate.is_some();
    let active = candidate.or(old).map(Arc::new);
    let effective = active.as_ref().map_or(config, |a| &a.effective);
    let acceptor = server_identity(effective)?;
    ensure!(
        identity_hash(config)? == fingerprint,
        "identity changed during startup"
    );
    let (evidence, initial) = if let Some(path) = &config.evidence_key {
        use sentinel_crypto::evidence::{Journal, Signer};
        let file = journal::private_open(&state_dir.join("fleet-hub/tls.jsonl"), true)?;
        let (log, peers) = Journal::open(
            &state_dir.join("fleet-hub/tls.jsonl"),
            file,
            Signer::load(path)?,
            config.max_disk_bytes.min(128 * 1024 * 1024),
        )?;
        let mut restored = peers
            .as_object()
            .and_then(|map| map.values().max_by_key(|v| v["observed_ms"].as_u64()))
            .cloned()
            .unwrap_or_else(|| json!({}));
        restored["peers"] = peers;
        restored["schema_version"] = json!(2);
        restored["replayed"] = json!(true);
        (Some(Arc::new(std::sync::Mutex::new(log))), restored)
    } else {
        ensure!(
            effective.pqc.compat_mode,
            "strict fleet requires an evidence signing key"
        );
        (None, Value::Null)
    };
    let listener = TcpListener::bind(config.bind).await?;
    if changed {
        if let Some(a) = &active {
            a.save(state_dir)?;
        }
    }
    Ok(BoundHub {
        active,
        state_dir: state_dir.into(),
        evidence,
        tls: tokio::sync::watch::channel(initial).0,
        listener,
        acceptor,
        fingerprint,
        config: config.clone(),
        handle,
    })
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}
async fn read_request<T: AsyncRead + Unpin>(
    stream: &mut T,
    max_body: usize,
) -> Result<HttpRequest> {
    let mut bytes = Vec::new();
    let end;
    loop {
        ensure!(bytes.len() < 8192, "fleet HTTP headers too large");
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        ensure!(n > 0, "incomplete fleet HTTP headers");
        bytes.extend_from_slice(&chunk[..n]);
        if let Some(at) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            end = at + 4;
            break;
        }
    }
    ensure!(end <= 8192, "fleet HTTP headers too large");
    let header = std::str::from_utf8(&bytes[..end])?;
    let mut lines = header.split("\r\n");
    let words = lines
        .next()
        .context("request line")?
        .split(' ')
        .collect::<Vec<_>>();
    ensure!(
        words.len() == 3 && words[2] == "HTTP/1.1" && matches!(words[0], "GET" | "POST"),
        "invalid fleet request line"
    );
    let method = words[0].to_owned();
    let path = words[1].to_owned();
    let mut length = None;
    for line in lines.filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once(':').context("malformed fleet header")?;
        let k = k.to_ascii_lowercase();
        ensure!(
            k != "transfer-encoding" && k != "expect",
            "unsupported fleet transfer framing"
        );
        if k == "content-length" {
            ensure!(length.is_none(), "duplicate fleet content length");
            length = Some(v.trim().parse::<usize>()?);
        }
    }
    let length = length.unwrap_or(0);
    ensure!(length <= max_body, "fleet request body too large");
    ensure!(method != "GET" || length == 0, "GET body forbidden");
    let total = end
        .checked_add(length)
        .context("fleet body length overflow")?;
    while bytes.len() < total {
        let mut chunk = [0u8; 8192];
        let capacity = (total - bytes.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..capacity]).await?;
        ensure!(n > 0, "incomplete fleet body");
        bytes.extend_from_slice(&chunk[..n]);
    }
    ensure!(bytes.len() == total, "fleet pipelining forbidden");
    Ok(HttpRequest {
        method,
        path,
        body: bytes[end..].to_vec(),
    })
}

async fn serve_request(
    stream: &mut TlsStream<TcpStream>,
    peer: &FleetPeerConfig,
    state: HubHandle,
    max: usize,
    tls: &tokio::sync::watch::Sender<Value>,
    active: Option<&Active>,
    policy_restricted: bool,
) -> Result<()> {
    let request = match read_request(stream, max).await {
        Ok(r) => r,
        Err(_) => {
            return respond(stream, 400, json!({"error":"invalid bounded HTTP request"})).await;
        }
    };
    if policy_restricted && request.path != "/v1/fleet/policy" {
        return respond(
            stream,
            403,
            json!({"error":"signed transport policy restricts this connection"}),
        )
        .await;
    }
    let host = peer.host_id.clone();
    let role = peer.role;
    let result: Result<Value> = match (request.method.as_str(), request.path.as_str(), role) {
        ("POST", "/v1/fleet/records", FleetPeerRole::Agent) => {
            let parsed = serde_json::from_slice::<RecordBatch>(&request.body);
            tokio::task::spawn_blocking(move || {
                let batch = parsed?;
                let receipt = state
                    .inner
                    .lock()
                    .map_err(|_| anyhow::anyhow!("fleet state poisoned"))?
                    .ingest(&host, batch)?;
                Ok(serde_json::to_value(receipt)?)
            })
            .await?
        }
        ("POST", "/v1/fleet/heartbeat", FleetPeerRole::Agent) => {
            let parsed = serde_json::from_slice::<Heartbeat>(&request.body);
            tokio::task::spawn_blocking(move || {
                let beat = parsed?;
                let receipt = state
                    .inner
                    .lock()
                    .map_err(|_| anyhow::anyhow!("fleet state poisoned"))?
                    .heartbeat(&host, beat)?;
                Ok(serde_json::to_value(receipt)?)
            })
            .await?
        }
        ("GET", "/v1/fleet/policy", _) if active.is_some() => {
            Ok(active.context("policy disabled")?.status())
        }
        ("POST", "/v1/fleet/policy", FleetPeerRole::Agent) if active.is_some() => {
            let current = active.context("policy disabled")?;
            let known: String = serde_json::from_slice(&request.body)?;
            if known == current.digest {
                if !policy_restricted {
                    tls.send_modify(|v| {
                        v["peers"][&host]["agent_revision"] = json!(current.revision)
                    });
                }
                Ok(Value::Null)
            } else {
                Ok(serde_json::to_value(current.envelope.as_ref())?)
            }
        }
        ("GET", "/v1/fleet/pqc", FleetPeerRole::Admin) => {
            let snapshot = tls.borrow().clone();
            tokio::task::spawn_blocking(move||{
                let budget=(1900usize*1024).saturating_sub(serde_json::to_vec(&snapshot)?.len());
                let posture=state.posture(&snapshot,budget)?;
                let mut report=json!({"schema_version":2,"generated_ms":unix_ms(),"components":{"fleet_tls":snapshot,"fleet_posture":posture}});
                let signature=state.report_key.sign(&serde_json::to_vec(&report)?)?;
                report["signature"]=json!(signature);
                Ok(report)
            }).await?
        }
        ("GET", "/v1/fleet/status", FleetPeerRole::Admin) => {
            tokio::task::spawn_blocking(move || Ok(serde_json::to_value(state.snapshot()?)?))
                .await?
        }
        ("GET", "/v1/fleet/recommendations", _) => {
            tokio::task::spawn_blocking(move || {
                Ok(serde_json::to_value(
                    state
                        .inner
                        .lock()
                        .map_err(|_| anyhow::anyhow!("fleet state poisoned"))?
                        .recommendations(),
                )?)
            })
            .await?
        }
        ("POST", "/v1/fleet/recommendations", FleetPeerRole::Admin) => {
            let parsed = serde_json::from_slice::<SignedRecommendation>(&request.body);
            tokio::task::spawn_blocking(move || {
                state
                    .inner
                    .lock()
                    .map_err(|_| anyhow::anyhow!("fleet state poisoned"))?
                    .publish(parsed?)?;
                Ok(json!({"accepted":true}))
            })
            .await?
        }
        _ => {
            return respond(
                stream,
                403,
                json!({"error":"certificate role cannot access this route"}),
            )
            .await
        }
    };
    match result {
        Ok(data) => respond(stream, 200, json!({"data":data})).await,
        Err(error) => {
            tracing::warn!(%error,host_id=%peer.host_id,"fleet request refused");
            respond(stream,409,json!({"error":"fleet identity, chain, signature or capacity policy rejected request"})).await
        }
    }
}
async fn respond(stream: &mut TlsStream<TcpStream>, status: u16, value: Value) -> Result<()> {
    let bytes = serde_json::to_vec(&value)?;
    ensure!(
        bytes.len() <= 2 * 1024 * 1024,
        "fleet response exceeds bound"
    );
    let header=format!("HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len());
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}
fn read_public(path: &Path) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink() && metadata.len() <= 64 * 1024,
        "invalid fleet certificate file"
    );
    Ok(fs::read(path)?)
}

#[derive(Clone)]
pub struct FleetClient {
    http: reqwest::Client,
    base: reqwest::Url,
    max_body: usize,
}
impl FleetClient {
    pub fn new(config: &FleetConfig) -> Result<Self> {
        let ca_bytes = read_public(config.ca_file.as_deref().context("fleet CA required")?)?;

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8))
            .https_only(true)
            .tls_built_in_root_certs(false);
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(&ca_bytes) {
            roots.add(certificate?)?;
        }
        ensure!(!roots.is_empty(), "fleet CA has no certificates");
        let certs = CertificateDer::pem_slice_iter(&read_public(
            config
                .cert_file
                .as_deref()
                .context("fleet client certificate required")?,
        )?)
        .collect::<std::result::Result<Vec<_>, _>>()?;
        if config.reload_identity {
            let leaf = certs.first().context("missing client leaf")?;
            check_lifetime(leaf)?;
            WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots.clone()),
                config.pqc.provider()?,
            )
            .build()?
            .verify_client_cert(
                leaf,
                &certs[1..],
                rustls::pki_types::UnixTime::now(),
            )?;
        }
        let tls = rustls::ClientConfig::builder_with_provider(config.pqc.provider()?)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots);
        let tls = if config.key_provider == "tpm2" {
            ensure!(
                config.pqc.compat_mode,
                "RSA TPM identity requires compat_mode"
            );
            let key = rustls::sign::CertifiedKey::new(
                certs,
                Arc::new(crate::TpmSigningKey::from_config(config)?),
            );
            tls.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)))
        } else {
            ensure!(
                config.key_provider == "file",
                "unsupported fleet key provider"
            );
            if !config.pqc.compat_mode {
                sentinel_crypto::require_volatile(
                    config
                        .key_file
                        .as_deref()
                        .context("fleet client key required")?,
                )?;
            }
            let der = PrivateKeyDer::from_pem_slice(&private_file(
                config
                    .key_file
                    .as_deref()
                    .context("fleet client key required")?,
                64 * 1024,
            )?)?;
            config.pqc.check_key(&der)?;
            tls.with_client_auth_cert(certs, der)?
        };
        builder = builder.use_preconfigured_tls(tls);
        let base = reqwest::Url::parse(
            config
                .hub_url
                .as_deref()
                .context("fleet hub origin required")?,
        )?;
        ensure!(
            base.scheme() == "https"
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none()
                && matches!(base.path(), "" | "/"),
            "fleet origin must be HTTPS"
        );
        Ok(Self {
            http: builder.build()?,
            base,
            max_body: config.max_body_bytes,
        })
    }
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: Option<Value>,
    ) -> Result<T> {
        let mut url = self.base.clone();
        url.set_path(path);
        let request = if let Some(body) = body {
            ensure!(
                serde_json::to_vec(&body)?.len() <= self.max_body,
                "fleet batch request too large"
            );
            self.http.post(url).json(&body)
        } else {
            self.http.get(url)
        };
        let mut response = request.send().await?.error_for_status()?;
        ensure!(
            response
                .content_length()
                .is_none_or(|n| n <= 2 * 1024 * 1024),
            "fleet response exceeds bound"
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                bytes.len() + chunk.len() <= 2 * 1024 * 1024,
                "fleet response exceeds bound"
            );
            bytes.extend_from_slice(&chunk);
        }
        let result: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            result.get("error").is_none(),
            "fleet server rejected request"
        );
        Ok(serde_json::from_value(
            result
                .get("data")
                .context("fleet response data missing")?
                .clone(),
        )?)
    }
    pub async fn write_records(&self, host_id: &str, records: &[AuditEntry]) -> Result<Receipt> {
        self.call(
            "/v1/fleet/records",
            Some(serde_json::to_value(RecordBatch {
                host_id: host_id.into(),
                records: records.to_vec(),
            })?),
        )
        .await
    }
    pub async fn heartbeat(&self, host_id: &str, seq: u64, head: &str) -> Result<Receipt> {
        self.call(
            "/v1/fleet/heartbeat",
            Some(serde_json::to_value(Heartbeat {
                host_id: host_id.into(),
                seq,
                head: head.into(),
            })?),
        )
        .await
    }
    pub async fn pqc(&self) -> Result<Value> {
        self.call("/v1/fleet/pqc", None).await
    }
    pub async fn status(&self) -> Result<HubSnapshot> {
        self.call("/v1/fleet/status", None).await
    }
    pub async fn recommendations(&self) -> Result<Vec<SignedRecommendation>> {
        self.call("/v1/fleet/recommendations", None).await
    }
    pub async fn publish(&self, signed: &SignedRecommendation) -> Result<()> {
        let _: Value = self
            .call(
                "/v1/fleet/recommendations",
                Some(serde_json::to_value(signed)?),
            )
            .await?;
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentCursor {
    seq: u64,
    head: String,
    offset: u64,
}
impl Default for AgentCursor {
    fn default() -> Self {
        Self {
            seq: 0,
            head: GENESIS.into(),
            offset: 0,
        }
    }
}
struct AgentJournal {
    audit_path: PathBuf,
    cursor_path: PathBuf,
    cursor: AgentCursor,
    _lock: File,
}
impl AgentJournal {
    fn open(state_dir: &Path, audit_path: &Path) -> Result<Self> {
        crate::private_dir(state_dir)?;
        let lock = journal::private_open(&state_dir.join("fleet-agent.lock"), true)?;
        fs2::FileExt::try_lock_exclusive(&lock).context("fleet agent cursor already active")?;
        let cursor_path = state_dir.join("fleet.cursor");
        if let Ok(meta) = fs::symlink_metadata(&cursor_path) {
            ensure!(
                meta.is_file() && !meta.file_type().is_symlink() && meta.len() < 1024,
                "invalid fleet cursor"
            );
        }
        let cursor = match fs::read(&cursor_path) {
            Ok(bytes) => {
                ensure!(bytes.len() < 1024, "fleet cursor too large");
                serde_json::from_slice(&bytes)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => AgentCursor::default(),
            Err(e) => return Err(e.into()),
        };
        let value = Self {
            audit_path: audit_path.into(),
            cursor_path,
            cursor,
            _lock: lock,
        };
        value.validate_cursor()?;
        Ok(value)
    }
    fn validate_cursor(&self) -> Result<()> {
        let mut seq = 0;
        let mut head = GENESIS.into();
        let mut offset = 0;
        read_committed(&self.audit_path, 0, |entry, bytes| {
            if seq < self.cursor.seq {
                ensure!(
                    entry.seq == seq + 1
                        && entry.previous_hash == head
                        && crate::entry_hash(&entry)? == entry.hash
                        && entry.id == entry.hash,
                    "invalid local fleet journal chain"
                );
                seq = entry.seq;
                head = entry.hash;
                offset += bytes as u64;
            }
            Ok(seq >= self.cursor.seq)
        })?;
        ensure!(
            seq == self.cursor.seq && head == self.cursor.head && offset == self.cursor.offset,
            "fleet cursor does not match local audit chain"
        );
        Ok(())
    }
    fn pending(&self, max_body: usize) -> Result<Vec<AuditEntry>> {
        let mut pending = Vec::new();
        let mut seq = self.cursor.seq;
        let mut head = self.cursor.head.clone();
        let mut size = 256;
        read_committed(&self.audit_path, self.cursor.offset, |entry, bytes| {
            ensure!(
                entry.seq == seq + 1
                    && entry.previous_hash == head
                    && crate::entry_hash(&entry)? == entry.hash
                    && entry.id == entry.hash,
                "invalid local audit chain during fleet replay"
            );
            if size + bytes > max_body {
                ensure!(
                    !pending.is_empty(),
                    "one audit record exceeds configured fleet request limit"
                );
                return Ok(true);
            }
            seq = entry.seq;
            head = entry.hash.clone();
            size += bytes;
            pending.push(entry);
            Ok(pending.len() == MAX_BATCH)
        })?;
        Ok(pending)
    }
    fn advance(&mut self, receipt: &Receipt) -> Result<()> {
        ensure!(
            receipt.seq >= self.cursor.seq,
            "fleet server cursor regressed"
        );
        let mut cursor = self.cursor.clone();
        read_committed(&self.audit_path, cursor.offset, |entry, bytes| {
            if cursor.seq >= receipt.seq {
                return Ok(true);
            }
            ensure!(
                entry.seq == cursor.seq + 1
                    && entry.previous_hash == cursor.head
                    && entry.id == entry.hash
                    && crate::entry_hash(&entry)? == entry.hash,
                "fleet receipt conflicts with local chain"
            );
            cursor.seq = entry.seq;
            cursor.head = entry.hash;
            cursor.offset += bytes as u64;
            Ok(cursor.seq == receipt.seq)
        })?;
        ensure!(
            cursor.seq == receipt.seq && cursor.head == receipt.head,
            "fleet receipt does not match committed local evidence"
        );
        journal::atomic_json(&self.cursor_path, &cursor)?;
        self.cursor = cursor;
        Ok(())
    }
}
fn read_committed(
    path: &Path,
    offset: u64,
    mut visit: impl FnMut(AuditEntry, usize) -> Result<bool>,
) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "fleet audit source must be a regular file"
        );
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure!(offset == 0, "fleet audit missing for nonzero cursor");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    ensure!(
        file.metadata()?.len() >= offset,
        "fleet audit truncated behind durable cursor"
    );
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = BufReader::new(file);
    loop {
        let mut bytes = Vec::new();
        let count = (&mut reader)
            .take((MAX_RECORD_BYTES + 1) as u64)
            .read_until(b'\n', &mut bytes)?;
        if count == 0 {
            break;
        }
        ensure!(
            count <= MAX_RECORD_BYTES,
            "fleet source record exceeds bound"
        );
        if bytes.last() != Some(&b'\n') {
            break;
        }
        let entry = serde_json::from_slice(&bytes)?;
        if visit(entry, count)? {
            break;
        }
    }
    Ok(())
}

/// Independent cursor leaves SynapCores replay untouched. No disk/database wait
/// is introduced into the detector path. Returned suggestions are still subject
/// to the receiving host's local verified-source/allowlist/TTL/circuit policy.
pub async fn run_agent(
    config: FleetConfig,
    state_dir: PathBuf,
    audit_path: PathBuf,
    suggestions: mpsc::Sender<SignedRecommendation>,
    stats: Arc<FleetStats>,
    shutdown: CancellationToken,
) -> Result<()> {
    validate_config(&config)?;
    ensure!(
        config.enabled && config.role == FleetRole::Agent,
        "fleet agent role required"
    );
    let base = config;
    let mut active = policy::cached(&base, &state_dir)?;
    let mut config = active.as_ref().map_or(&base, |a| &a.effective).clone();
    let mut fingerprint = identity_hash(&config)?;
    let mut client = FleetClient::new(&config)?;
    let mut poll = Instant::now();
    if let Some(a) = &active {
        stats.policy_revision.store(a.revision, Ordering::Relaxed);
    }
    ensure!(
        identity_hash(&config)? == fingerprint,
        "identity changed during startup"
    );
    let state = state_dir.clone();
    let source = audit_path.clone();
    let journal = Arc::new(std::sync::Mutex::new(
        tokio::task::spawn_blocking(move || AgentJournal::open(&state, &source)).await??,
    ));
    let mut seen: HashMap<String, u64> = HashMap::new();
    let mut last_heartbeat = Instant::now() - Duration::from_secs(config.heartbeat_secs);
    let mut delay = config.interval_secs;
    loop {
        tokio::select! {_=shutdown.cancelled()=>return Ok(()),_=tokio::time::sleep(Duration::from_secs(delay))=>{}}
        if config.reload_identity {
            match reload(&config, &fingerprint, || FleetClient::new(&config)) {
                Ok(Some((next, digest))) => {
                    client = next;
                    fingerprint = digest;
                    tracing::info!("fleet agent identity renewed");
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(%error,"rejecting replacement agent identity"),
            }
        }
        let cycle: Result<bool> = async {
            if base.policy_sync.is_some() && (active.is_none() || Instant::now() >= poll) {
                let known = active.as_ref().map_or("", |a| a.digest.as_str());
                let update: Option<Envelope> =
                    client.call("/v1/fleet/policy", Some(json!(known))).await?;
                if let Some(envelope) = update {
                    let next = policy::check(&base, envelope, active.as_ref())?;
                    let candidate = FleetClient::new(&next.effective)?;
                    // Prove the proposed transport can still reach this hub before committing.
                    let status: Value = candidate.call("/v1/fleet/policy", None).await?;
                    ensure!(
                        status["sha256"] == next.digest,
                        "hub policy changed during activation"
                    );
                    next.save(&state_dir)?;
                    stats
                        .policy_revision
                        .store(next.revision, Ordering::Relaxed);
                    config = next.effective.clone();
                    client = candidate;
                    active = Some(next);
                    poll = Instant::now();
                } else {
                    ensure!(active.is_some(), "missing initial fleet policy");
                    poll = Instant::now() + Duration::from_secs(15);
                }
            }
            let cap = config.max_body_bytes;
            let log = journal.clone();
            let pending = tokio::task::spawn_blocking(move || {
                log.lock()
                    .map_err(|_| anyhow::anyhow!("fleet agent lock poisoned"))?
                    .pending(cap)
            })
            .await??;
            stats.pending.store(pending.len() as u64, Ordering::Relaxed);
            let full = pending.len() == MAX_BATCH;
            if !pending.is_empty() {
                let receipt = client.write_records(&config.host_id, &pending).await?;
                ensure!(
                    receipt.host_id == config.host_id,
                    "fleet hub returned another host's receipt"
                );
                let log = journal.clone();
                tokio::task::spawn_blocking(move || {
                    log.lock()
                        .map_err(|_| anyhow::anyhow!("fleet agent lock poisoned"))?
                        .advance(&receipt)
                })
                .await??;
                stats
                    .records_sent
                    .fetch_add(pending.len() as u64, Ordering::Relaxed);
                stats.last_sync_ms.store(unix_ms(), Ordering::Relaxed);
            }
            if last_heartbeat.elapsed() >= Duration::from_secs(config.heartbeat_secs) {
                let cursor = journal
                    .lock()
                    .map_err(|_| anyhow::anyhow!("fleet agent lock poisoned"))?
                    .cursor
                    .clone();
                client
                    .heartbeat(&config.host_id, cursor.seq, &cursor.head)
                    .await?;
                stats.heartbeat_ms.store(unix_ms(), Ordering::Relaxed);
                last_heartbeat = Instant::now();
            }
            if let Some(key) = &config.recommendations_public_key {
                for signed in client.recommendations().await? {
                    verify_recommendation(&signed, key, unix_ms())?;
                    if seen.contains_key(&signed.recommendation.id) {
                        continue;
                    }
                    if seen.len() >= 1024 {
                        seen.retain(|_, until| *until > unix_ms());
                    }
                    ensure!(
                        seen.len() < 1024,
                        "fleet recommendation receive cap reached"
                    );
                    let id = signed.recommendation.id.clone();
                    let expires = signed.recommendation.expires_ms;
                    match suggestions.try_send(signed) {
                        Ok(()) => {
                            seen.insert(id, expires);
                            stats.suggestions.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(_) => break,
                    }
                }
            }
            stats
                .pending
                .store(if full { MAX_BATCH as u64 } else { 0 }, Ordering::Relaxed);
            Ok(full)
        }
        .await;
        match cycle {
            Ok(full) => delay = if full { 0 } else { config.interval_secs },
            Err(error) => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error,"fleet synchronization deferred; local audit retained");
                delay = (delay.max(1) * 2).min(30);
            }
        }
    }
}

#[test]
fn rates_are_per_authenticated_peer_and_minute() {
    let mut rates = Rates::default();
    assert_eq!(rates.observe("one", 100), 1);
    assert_eq!(rates.observe("one", 110), 2);
    assert_eq!(rates.observe("two", 110), 1);
    assert_eq!(rates.observe("one", 60000), 1);
}

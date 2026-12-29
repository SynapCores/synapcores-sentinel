use anyhow::Result;
use rustls::pki_types::{pem::PemObject, CertificateDer};
use sentinel_core::FleetConfig;
use sentinel_fleet::{
    bind_hub, provision_with_policy, run_agent, verify_recommendation, FleetClient, FleetStats,
};
use sentinel_store::AuditLog;
use serde_json::json;
use std::{fs, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

struct Fixture {
    _temp: tempfile::TempDir,
    pki: PathBuf,
    state: PathBuf,
    hub: FleetConfig,
}
impl Fixture {
    fn new() -> Result<Self> {
        let temp = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
        }
        let pki = temp.path().join("pki");
        provision_with_policy(
            &pki,
            &["agent-a".into(), "agent-b".into(), "unregistered".into()],
            &[],
            1,
            true,
        )?;
        let mut hub: FleetConfig = serde_json::from_slice(&fs::read(pki.join("hub.fleet.json"))?)?;
        hub.bind = "127.0.0.1:0".parse()?;
        hub.peers.retain(|p| p.host_id != "unregistered");
        let state = temp.path().join("hub-state");
        Ok(Self {
            _temp: temp,
            state,
            pki,
            hub,
        })
    }
    fn client(&self, id: &str, url: &str) -> Result<FleetConfig> {
        let mut config: FleetConfig =
            serde_json::from_slice(&fs::read(self.pki.join(format!("{id}.fleet.json")))?)?;
        config.hub_url = Some(url.into());
        config.interval_secs = 1;
        config.heartbeat_secs = 1;
        Ok(config)
    }
    fn audit(&self, id: &str) -> Result<AuditLog> {
        AuditLog::open(&self._temp.path().join(id), 1024 * 1024)
    }
}
async fn wait(mut predicate: impl FnMut() -> bool) {
    for _ in 0..100 {
        if predicate() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("fleet condition deadline exceeded")
}

#[tokio::test]
async fn mtls_roles_identity_and_original_hash_chains_are_enforced() -> Result<()> {
    let fixture = Fixture::new()?;
    let hub = bind_hub(&fixture.hub, &fixture.state).await?;
    let tls = hub.tls_evidence();
    assert!(tls.borrow().is_null());
    let handle = hub.handle();
    let url = format!("https://{}", hub.local_addr()?);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(hub.run(cancel.clone()));
    let agent = FleetClient::new(&fixture.client("agent-a", &url)?)?;
    let admin = FleetClient::new(&fixture.client("admin", &url)?)?;
    let mut audit = fixture.audit("source-a")?;
    let entry =
        audit.append(json!({"type":"event","event":{"sensor":"test","src":"192.0.2.10"}}))?;
    assert_eq!(
        agent
            .write_records("agent-a", std::slice::from_ref(&entry))
            .await?
            .seq,
        1
    );
    assert_eq!(
        agent
            .write_records("agent-a", std::slice::from_ref(&entry))
            .await?
            .seq,
        1
    );
    assert_eq!(tls.borrow()["group"], "X25519MLKEM768");
    assert_eq!(tls.borrow()["protocol"], "TLSv1_3");
    for key in ["protocol", "cipher_suite", "group"] {
        assert!(tls.borrow()[key].is_string(), "{key}");
    }
    assert!(agent
        .write_records("agent-b", std::slice::from_ref(&entry))
        .await
        .is_err());
    assert!(agent.status().await.is_err());
    assert!(agent.pqc().await.is_err());
    assert_eq!(
        admin.pqc().await?["components"]["fleet_tls"]["peers"]["agent-a"]["group"],
        "X25519MLKEM768"
    );
    assert_eq!(
        admin
            .status()
            .await?
            .hosts
            .iter()
            .find(|h| h.host_id == "agent-a")
            .unwrap()
            .records,
        1
    );
    let mut altered = entry.clone();
    altered.payload = json!({"command":"disable protection"});
    assert!(agent.write_records("agent-a", &[altered]).await.is_err());
    let mut gap = audit.append(json!({"type":"second"}))?;
    gap.seq = 3;
    assert!(agent.write_records("agent-a", &[gap]).await.is_err());
    let unknown = FleetClient::new(&fixture.client("unregistered", &url)?)?;
    assert!(unknown.recommendations().await.is_err());
    let foreign = Fixture::new()?;
    let mut wrong_ca = foreign.client("agent-a", &url)?;
    wrong_ca.ca_file = fixture.hub.ca_file.clone();
    assert!(FleetClient::new(&wrong_ca)?
        .recommendations()
        .await
        .is_err());
    assert_eq!(
        handle
            .snapshot()?
            .hosts
            .iter()
            .find(|h| h.host_id == "agent-a")
            .unwrap()
            .records,
        1
    );
    cancel.cancel();
    task.await??;
    drop(handle);
    let reloaded = bind_hub(&fixture.hub, &fixture.state).await?;
    assert_eq!(
        reloaded
            .handle()
            .snapshot()?
            .hosts
            .iter()
            .find(|h| h.host_id == "agent-a")
            .unwrap()
            .head,
        entry.hash
    );
    Ok(())
}

#[tokio::test]
async fn offline_agent_replays_after_restart_and_anchors_remote_head() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let reserved = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = reserved.local_addr()?;
    drop(reserved);
    fixture.hub.bind = addr;
    let url = format!("https://{addr}");
    let mut audit = fixture.audit("source-offline")?;
    audit.append(json!({"type":"first"}))?;
    audit.append(json!({"type":"second"}))?;
    let source = fixture._temp.path().join("source-offline/audit.jsonl");
    let state = fixture._temp.path().join("agent-state");
    let config = fixture.client("agent-a", &url)?;
    let stats = Arc::new(FleetStats::default());
    let (tx, _rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_agent(
        config.clone(),
        state.clone(),
        source.clone(),
        tx,
        stats.clone(),
        cancel.clone(),
    ));
    wait(|| stats.errors.load(std::sync::atomic::Ordering::Relaxed) > 0).await;
    assert!(!state.join("fleet.cursor").exists());
    cancel.cancel();
    task.await??;
    audit.append(json!({"type":"third during outage"}))?;
    let hub = bind_hub(&fixture.hub, &fixture.state).await?;
    let handle = hub.handle();
    let hub_cancel = CancellationToken::new();
    let hub_task = tokio::spawn(hub.run(hub_cancel.clone()));
    let stats = Arc::new(FleetStats::default());
    let (tx, _rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(run_agent(
        config,
        state,
        source,
        tx,
        stats.clone(),
        cancel.clone(),
    ));
    wait(|| {
        stats
            .records_sent
            .load(std::sync::atomic::Ordering::Relaxed)
            == 3
            && stats
                .heartbeat_ms
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0
    })
    .await;
    let snapshot = handle.snapshot()?;
    let host = snapshot
        .hosts
        .iter()
        .find(|h| h.host_id == "agent-a")
        .unwrap();
    assert_eq!(host.records, 3);
    assert_eq!(host.head, audit.summary().head);
    assert!(!host.stale);
    assert!(
        fixture
            .state
            .join("fleet-hub/anchors/audit.jsonl")
            .metadata()?
            .len()
            > 0
    );
    cancel.cancel();
    task.await??;
    hub_cancel.cancel();
    hub_task.await??;
    Ok(())
}

#[tokio::test]
async fn quorum_recommendations_are_signed_expiring_and_idempotent() -> Result<()> {
    let mut fixture = Fixture::new()?;
    fixture.hub.allow_auto_block = true;
    let hub = bind_hub(&fixture.hub, &fixture.state).await?;
    let url = format!("https://{}", hub.local_addr()?);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(hub.run(cancel.clone()));
    let a = FleetClient::new(&fixture.client("agent-a", &url)?)?;
    let b = FleetClient::new(&fixture.client("agent-b", &url)?)?;
    let admin = FleetClient::new(&fixture.client("admin", &url)?)?;
    let event = json!({"type":"event","event":{"src":"192.0.2.66","verified_src":true},"finding":{"score":100},"decision":{"action":"would_block"}});
    let first = fixture.audit("source-quorum-a")?.append(event.clone())?;
    a.write_records("agent-a", &[first]).await?;
    assert!(a.recommendations().await?.is_empty());
    let second = fixture.audit("source-quorum-b")?.append(event)?;
    b.write_records("agent-b", &[second]).await?;
    let recs = a.recommendations().await?;
    assert_eq!(recs.len(), 1);
    let rec = recs[0].clone();
    verify_recommendation(
        &rec,
        fixture.hub.recommendations_public_key.as_deref().unwrap(),
        sentinel_core::unix_ms(),
    )?;
    assert_eq!(rec.recommendation.evidence_hosts.len(), 2);
    assert!(a.publish(&rec).await.is_err());
    admin.publish(&rec).await?;
    assert_eq!(admin.recommendations().await?.len(), 1);
    let mut tampered = rec.clone();
    tampered.recommendation.ttl_secs = 86401;
    assert!(admin.publish(&tampered).await.is_err());
    let mut tampered = rec.clone();
    tampered.recommendation.target = "192.0.2.77".parse()?;
    assert!(admin.publish(&tampered).await.is_err());
    let mut expired = rec;
    expired.recommendation.expires_ms = 0;
    assert!(admin.publish(&expired).await.is_err());
    cancel.cancel();
    task.await??;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn symlinked_hub_state_is_rejected_without_touching_target() -> Result<()> {
    let fixture = Fixture::new()?;
    let elsewhere = fixture._temp.path().join("innocent");
    fs::create_dir_all(&elsewhere)?;
    fs::write(elsewhere.join("keep"), b"untouched")?;
    fs::create_dir_all(&fixture.state)?;
    std::os::unix::fs::symlink(&elsewhere, fixture.state.join("fleet-hub"))?;
    assert!(bind_hub(&fixture.hub, &fixture.state).await.is_err());
    assert_eq!(fs::read(elsewhere.join("keep"))?, b"untouched");
    Ok(())
}

#[tokio::test]
async fn expired_mtls_identity_is_refused() -> Result<()> {
    let fixture = Fixture::new()?;
    let key = fixture.pki.join("agent-a.key.pem");
    let csr = fixture.pki.join("expired.csr");
    let cert = fixture.pki.join("expired.pem");
    let run = |args: &[&std::ffi::OsStr]| -> Result<()> {
        let status = std::process::Command::new("openssl")
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        anyhow::ensure!(
            status.success(),
            "OpenSSL expired fixture generation failed"
        );
        Ok(())
    };
    let os = |s: &'static str| std::ffi::OsStr::new(s);
    run(&[
        os("req"),
        os("-new"),
        os("-key"),
        key.as_os_str(),
        os("-subj"),
        os("/CN=agent-a"),
        os("-out"),
        csr.as_os_str(),
    ])?;
    fs::create_dir_all(fixture.pki.join("newcerts"))?;
    fs::write(fixture.pki.join("index"), b"")?;
    fs::write(fixture.pki.join("serial"), b"1000\n")?;
    let ca_config = fixture.pki.join("expired-ca.cnf");
    fs::write(&ca_config,format!("[ca]\ndefault_ca=local\n[local]\ndatabase={}\nserial={}\nnew_certs_dir={}\nprivate_key={}\ncertificate={}\ndefault_md=sha256\ndefault_days=1\npolicy=identity\nx509_extensions=client_identity\n[identity]\ncommonName=supplied\n[client_identity]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n",fixture.pki.join("index").display(),fixture.pki.join("serial").display(),fixture.pki.join("newcerts").display(),fixture.pki.join("ca.key.pem").display(),fixture.pki.join("ca.pem").display()))?;
    run(&[
        os("ca"),
        os("-batch"),
        os("-notext"),
        os("-config"),
        ca_config.as_os_str(),
        os("-startdate"),
        os("20200101000000Z"),
        os("-enddate"),
        os("20200102000000Z"),
        os("-in"),
        csr.as_os_str(),
        os("-out"),
        cert.as_os_str(),
    ])?;
    let mut hub_config = fixture.hub.clone();
    let expired_der = CertificateDer::pem_slice_iter(&fs::read(&cert)?)
        .next()
        .unwrap()?;
    use sha2::Digest;
    let pin = hex::encode(sha2::Sha256::digest(expired_der.as_ref()));
    hub_config
        .peers
        .iter_mut()
        .find(|p| p.host_id == "agent-a")
        .unwrap()
        .cert_sha256 = pin;
    let hub = bind_hub(&hub_config, &fixture.state).await?;
    let url = format!("https://{}", hub.local_addr()?);
    let cancel = CancellationToken::new();
    let task = tokio::spawn(hub.run(cancel.clone()));
    let mut config = fixture.client("agent-a", &url)?;
    config.cert_file = Some(cert);
    assert!(FleetClient::new(&config)?.recommendations().await.is_err());
    cancel.cancel();
    task.await??;
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn strict_mldsa_fleet() -> Result<()> {
    if !std::process::Command::new("/usr/bin/openssl")
        .args(["list", "-signature-algorithms"])
        .output()?
        .stdout
        .windows(9)
        .any(|w| w == b"ML-DSA-65")
    {
        eprintln!("ML-DSA provisioning unavailable on this OpenSSL version");
        return Ok(());
    }
    let temp = tempfile::tempdir_in("/dev/shm")?;
    let dir = temp.path().join("fleet");
    sentinel_fleet::provision(&dir, &["one".into(), "two".into()], &[], 1)?;
    let mut cfg: FleetConfig = serde_json::from_slice(&fs::read(dir.join("hub.fleet.json"))?)?;
    cfg.bind = "127.0.0.1:0".parse()?;
    let hub = bind_hub(&cfg, &temp.path().join("state")).await?;
    let url = format!("https://{}", hub.local_addr()?);
    let tls = hub.tls_evidence();
    let cancel = CancellationToken::new();
    let task = tokio::spawn(hub.run(cancel.clone()));
    for id in ["admin", "one", "two"] {
        let mut client: FleetConfig =
            serde_json::from_slice(&fs::read(dir.join(format!("{id}.fleet.json")))?)?;
        client.hub_url = Some(url.clone());
        let result = FleetClient::new(&client)?.status().await;
        if id == "admin" {
            result?;
        }
        assert_eq!(tls.borrow()["peers"][id]["group"], "X25519MLKEM768");
    }
    cancel.cancel();
    task.await??;
    let state = temp.path().join("state");
    let reloaded = bind_hub(&cfg, &state).await?;
    assert_eq!(
        reloaded.tls_evidence().borrow()["peers"]["one"]["enforced"],
        true
    );
    drop(reloaded);
    let path = state.join("fleet-hub/tls.jsonl");
    let mut bytes = fs::read(&path)?;
    let pos = bytes.windows(5).position(|w| w == b"admin").unwrap();
    bytes[pos] = b'X';
    fs::write(&path, bytes)?;
    assert!(bind_hub(&cfg, &state).await.is_err());
    Ok(())
}

#[tokio::test]
async fn classical_only_refused_and_reported() -> Result<()> {
    let f = Fixture::new()?;
    let hub = bind_hub(&f.hub, &f.state).await?;
    let addr = hub.local_addr()?;
    let tls = hub.tls_evidence();
    let cancel = CancellationToken::new();
    let task = tokio::spawn(hub.run(cancel.clone()));
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        f.pki.join("ca.pem"),
    )?)?)?;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let stream = tokio::net::TcpStream::connect(addr).await?;
    let err = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into()?, stream)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("HandshakeFailure"), "{err}");
    assert_eq!(tls.borrow()["refusals"], 1);
    cancel.cancel();
    task.await??;
    Ok(())
}

#[tokio::test]
async fn compatibility_records_classical_exchange() -> Result<()> {
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut fixture = Fixture::new()?;
    fixture.hub.pqc.hybrid_required = false;
    let hub = bind_hub(&fixture.hub, &fixture.state).await?;
    let tls = hub.tls_evidence();
    let addr = hub.local_addr()?;
    let cancel = CancellationToken::new();
    let task = tokio::spawn(hub.run(cancel.clone()));
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let read = |name: &str| fs::read(fixture.pki.join(name));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&read("ca.pem")?)?)?;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_slice(&read("admin.cert.pem")?)?],
            PrivateKeyDer::from_pem_slice(&read("admin.key.pem")?)?,
        )?;
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into()?, tcp)
        .await?;
    stream
        .write_all(b"GET /v1/fleet/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await?;
    let mut buf = [0; 16];
    stream.read_exact(&mut buf).await?;
    assert_eq!(tls.borrow()["finding"], "pq_downgrade");
    assert_eq!(tls.borrow()["downgrades"], 1);
    assert_eq!(tls.borrow()["enforced"], false);
    cancel.cancel();
    task.await??;
    Ok(())
}

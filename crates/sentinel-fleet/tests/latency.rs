//! Loopback-independent cryptographic overhead with identical ML-DSA authentication.
#![cfg(target_os = "linux")]
use anyhow::{ensure, Result};
use rustls::{
    client::ClientConnection,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::{ServerConnection, WebPkiClientVerifier},
    RootCertStore,
};
use std::{fs, path::Path, sync::Arc, time::Instant};

fn sample(dir: &Path, hybrid: bool) -> Result<u128> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    use rustls::crypto::aws_lc_rs::kx_group;
    provider.kx_groups = vec![if hybrid {
        kx_group::X25519MLKEM768
    } else {
        kx_group::X25519
    }];
    let provider = Arc::new(provider);
    let cert = |id: &str| -> Result<_> {
        Ok(CertificateDer::from_pem_slice(&fs::read(
            dir.join(format!("{id}.cert.pem")),
        )?)?)
    };
    let key = |id: &str| -> Result<_> {
        Ok(PrivateKeyDer::from_pem_slice(&fs::read(
            dir.join(format!("{id}.key.pem")),
        )?)?)
    };
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(&fs::read(
        dir.join("ca.pem"),
    )?)?)?;
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
            .build()?;
    let tls = &[&rustls::version::TLS13];
    let server = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(tls)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![cert("hub")?], key("hub")?)?,
    );
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(tls)?
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![cert("node")?], key("node")?)?;
    client.resumption = rustls::client::Resumption::disabled();
    let client = Arc::new(client);
    let mut times = Vec::new();
    for _ in 0..31 {
        let start = Instant::now();
        let mut c = ClientConnection::new(client.clone(), "localhost".try_into()?)?;
        let mut s = ServerConnection::new(server.clone())?;
        for _ in 0..8 {
            let mut buf = vec![];
            while c.wants_write() {
                c.write_tls(&mut buf)?;
            }
            let mut flight = buf.as_slice();
            while !flight.is_empty() {
                ensure!(s.read_tls(&mut flight)? > 0, "stalled handshake");
                s.process_new_packets()?;
            }
            buf.clear();
            while s.wants_write() {
                s.write_tls(&mut buf)?;
            }
            let mut flight = buf.as_slice();
            while !flight.is_empty() {
                ensure!(c.read_tls(&mut flight)? > 0, "stalled handshake");
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                break;
            }
        }
        ensure!(
            !c.is_handshaking() && !s.is_handshaking(),
            "incomplete handshake"
        );
        times.push(start.elapsed().as_micros());
    }
    times.sort_unstable();
    Ok(times[15])
}

#[test]
#[ignore = "run on representative hardware for the SRD latency budget"]
fn hybrid_handshake_budget() -> Result<()> {
    let temp = tempfile::tempdir_in("/dev/shm")?;
    let dir = temp.path().join("pki");
    sentinel_fleet::provision(&dir, &["node".into()], &[], 1)?;
    let baseline = sample(&dir, false)?;
    let hybrid = sample(&dir, true)?;
    println!("Median TLS 1.3 mutual authentication in microseconds, X25519 {baseline}, X25519MLKEM768 {hybrid}");
    ensure!(hybrid < baseline + 5000, "hybrid overhead exceeded 5 ms");
    Ok(())
}

//! Only explicitly configured loopback ports. No DNS resolution or network enumeration.
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer},
    ClientConfig, ClientConnection, RootCertStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::Read,
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub service: String,
    pub address: SocketAddr,
    pub protocol: String,
    pub server_name: Option<String>,
    pub ca: Option<PathBuf>,
    pub declaration: Option<PathBuf>,
}

// Delegate all authentication to WebPKI. Capture a scheme only after successful verification.
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    scheme: std::sync::Mutex<Option<SignatureScheme>>,
}
impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(end, chain, name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let valid = self
            .inner
            .verify_tls12_signature(message, cert, signature)?;
        if let Ok(mut scheme) = self.scheme.lock() {
            *scheme = Some(signature.scheme);
        }
        Ok(valid)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let valid = self
            .inner
            .verify_tls13_signature(message, cert, signature)?;
        if let Ok(mut scheme) = self.scheme.lock() {
            *scheme = Some(signature.scheme);
        }
        Ok(valid)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl Listener {
    pub fn observe(&self) -> Result<Value> {
        ensure!(
            self.address.ip().is_loopback() && self.address.port() != 0,
            "only loopback listeners are allowed"
        );
        ensure!(
            !self.service.is_empty() && self.service.len() <= 64,
            "invalid service"
        );
        let mut sample = match self.protocol.as_str() {
            "tls" => self.tls()?,
            "ssh" => self.ssh()?,
            _ => anyhow::bail!("protocol must be tls or ssh"),
        };
        let group = sample["group"].as_str().unwrap_or("");
        let pq = crate::identify(group).parameter == Some("ML-KEM-768")
            || crate::identify(group).parameter == Some("ML-KEM-1024");
        sample["hybrid"] = json!(pq && crate::identify(group).class == crate::Class::Hybrid);
        sample["host"] = json!(crate::services::hostname());
        sample["method"] = json!("negotiated");
        sample["service"] = json!(self.service);
        sample["address"] = json!(self.address);
        sample["observed_ms"] = json!(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis());
        sample["finding"] = json!(if sample["hybrid"] == true {
            "hybrid_negotiated"
        } else {
            "hybrid_unconfirmed"
        });
        if let Some(path) = &self.declaration {
            let group = sample["group"].as_str().unwrap_or_default();
            match crate::inventory(path) {
                Ok(assets) => {
                    let keys: Vec<_> = assets
                        .iter()
                        .filter(|a| match self.protocol.as_str() {
                            "ssh" => a.directive == "kexalgorithms",
                            _ => matches!(
                                a.directive.as_str(),
                                "groups" | "curves" | "ssl_ecdh_curve" | "tls-groups"
                            ),
                        })
                        .collect();
                    if !keys.is_empty() && !group.is_empty() {
                        let matched = keys
                            .iter()
                            .find(|a| a.algorithm.eq_ignore_ascii_case(group));
                        let conflict = matched.is_none();
                        sample["declaration_conflict"] = json!(conflict);
                        sample["declaration"] =
                            json!({"source":path,"line":matched.map_or(keys[0].line,|a|a.line)});
                        if conflict {
                            sample["finding"] = json!("declared_negotiated_mismatch");
                        }
                    }
                }
                Err(_) => sample["declaration_unavailable"] = json!(true),
            }
        }
        Ok(sample)
    }
    fn tls(&self) -> Result<Value> {
        let mut roots = RootCertStore::empty();
        let path = self
            .ca
            .clone()
            .unwrap_or_else(|| "/etc/ssl/certs/ca-certificates.crt".into());
        ensure!(path.is_file(), "CA must be a regular file");
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 2 * 1024 * 1024, "CA file too large");
        for c in CertificateDer::pem_slice_iter(&bytes) {
            roots.add(c?)?;
        }
        let provider = sentinel_crypto::Policy {
            allow_alternate_hybrid: !sentinel_crypto::fips_build(),
            compat_mode: true,
            hybrid_required: false,
            ..Default::default()
        }
        .provider()?;
        let verifier = Arc::new(RecordingVerifier {
            inner: rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()?,
            scheme: Default::default(),
        });
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        let name = self
            .server_name
            .clone()
            .unwrap_or_else(|| self.address.ip().to_string());
        let mut conn = ClientConnection::new(Arc::new(cfg), name.try_into()?)?;
        let end = Instant::now() + Duration::from_secs(3);
        let mut tcp = TcpStream::connect_timeout(&self.address, Duration::from_secs(3))?;
        while conn.is_handshaking() {
            let left = end
                .checked_duration_since(Instant::now())
                .context("probe timeout")?;
            tcp.set_read_timeout(Some(left))?;
            tcp.set_write_timeout(Some(left))?;
            conn.write_tls(&mut tcp)?;
            ensure!(conn.read_tls(&mut tcp)? > 0, "premature TLS close");
            conn.process_new_packets()?;
        }
        while conn.wants_write() {
            tcp.set_write_timeout(Some(
                end.checked_duration_since(Instant::now())
                    .context("probe timeout")?,
            ))?;
            conn.write_tls(&mut tcp)?;
        }
        let chain = conn
            .peer_certificates()
            .context("no certificates")?
            .iter()
            .map(|der| crate::materials::certificate(std::path::Path::new("tls"), der))
            .collect::<std::io::Result<Vec<_>>>()?;
        Ok(
            json!({"signature":verifier.scheme.lock().ok().and_then(|s|s.map(|v|format!("{v:?}"))),"protocol":format!("{:?}",conn.protocol_version().context("missing protocol")?),"cipher_suite":format!("{:?}",conn.negotiated_cipher_suite().context("missing cipher")?.suite()),"group":conn.negotiated_key_exchange_group().map(|g|format!("{:?}",g.name())),"chain":chain,"authenticated":true}),
        )
    }
    fn ssh(&self) -> Result<Value> {
        // Reject all unknown host keys before user authentication. Extract only negotiated identifiers.
        let mut child = Command::new("/usr/bin/timeout")
            .env_clear()
            .args([
                "-k",
                "1",
                "3",
                "/usr/bin/ssh",
                "-vv",
                "-F",
                "/dev/null",
                "-oBatchMode=yes",
                "-oStrictHostKeyChecking=yes",
                "-oUserKnownHostsFile=/dev/null",
                "-oGlobalKnownHostsFile=/dev/null",
                "-oIdentityAgent=none",
                "-oIdentitiesOnly=yes",
                "-oConnectTimeout=2",
                "-p",
                &self.address.port().to_string(),
                &self.address.ip().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut output = String::new();
        let result = child
            .stderr
            .take()
            .context("no probe output")?
            .take(65537)
            .read_to_string(&mut output);
        let status = child.wait()?;
        ensure!(
            result? <= 65536
                && status.code() == Some(255)
                && output.contains("Host key verification failed"),
            "SSH key exchange unavailable"
        );
        let field = |prefix: &str| {
            output
                .lines()
                .find_map(|l| l.strip_prefix(prefix))
                .and_then(|v| v.split_whitespace().next())
                .filter(|s| s.len() <= 128)
                .context("missing SSH negotiation field")
        };
        Ok(
            json!({"protocol":"SSH-2","group":field("debug1: kex: algorithm: ")?,"signature":field("debug1: kex: host key algorithm: ")?,"cipher_suite":field("debug1: kex: server->client cipher: ")?,"authenticated":false}),
        )
    }
}

#[test]
fn loopback_only() {
    let listener = Listener {
        service: "ssh".into(),
        address: "192.0.2.1:22".parse().unwrap(),
        protocol: "ssh".into(),
        server_name: None,
        ca: None,
        declaration: None,
    };
    assert!(listener
        .observe()
        .unwrap_err()
        .to_string()
        .contains("loopback"));
}

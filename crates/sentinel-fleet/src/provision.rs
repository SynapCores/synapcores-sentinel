use crate::valid_host_id;
use anyhow::{ensure, Context, Result};
use ed25519_dalek::SigningKey;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use sentinel_core::{FleetConfig, FleetPeerConfig, FleetPeerRole, FleetRole};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Creates a private reviewable PKI/config directory; installs nothing and does
/// not start a service. The CA and signing seed stay on the operator's machine.
pub fn provision(dir: &Path, hosts: &[String], hub_names: &[String], days: u32) -> Result<Value> {
    provision_with_policy(dir, hosts, hub_names, days, false)
}

pub fn provision_with_policy(
    dir: &Path,
    hosts: &[String],
    hub_names: &[String],
    days: u32,
    compat_mode: bool,
) -> Result<Value> {
    if !compat_mode {
        ensure!(days == 1, "strict identities have a 24-hour lifetime");
    }
    ensure!(
        !dir.exists(),
        "fleet provisioning destination already exists"
    );
    ensure!(
        !hosts.is_empty()
            && hosts.len() <= 64
            && hosts
                .iter()
                .all(|h| valid_host_id(h) && !matches!(h.as_str(), "hub" | "admin" | "ca")),
        "provide 1..64 safe unique host IDs (hub/admin/ca reserved)"
    );
    let unique = hosts.iter().collect::<std::collections::HashSet<_>>();
    ensure!(unique.len() == hosts.len(), "duplicate fleet host ID");
    ensure!(
        (1..=30).contains(&days),
        "fleet certificates must last 1..30 days"
    );
    ensure!(
        hub_names.len() <= 16
            && hub_names.iter().all(|name| !name.is_empty()
                && name.len() <= 253
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))),
        "invalid fleet hub SAN name"
    );
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    if !compat_mode {
        sentinel_crypto::require_volatile(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(parent)?.permissions().mode();
        ensure!(
            mode & 0o022 == 0 || mode & 0o1000 != 0,
            "fleet provisioning parent must not be group/world writable without sticky protection"
        );
    }
    let mut create = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        create.mode(0o700);
    }
    create
        .create(dir)
        .context("create new exclusive private fleet PKI directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let dir = dir.canonicalize()?;
    let call = |args: &[&str]| -> Result<()> {
        let args: Vec<_> = args
            .iter()
            .copied()
            .filter(|a| compat_mode || *a != "-sha256")
            .collect();
        openssl_bounded(&dir, &args, false)?;
        Ok(())
    };
    let generate = |name: &str| -> Result<()> {
        if compat_mode {
            return write_tls_private_key(&dir.join(name));
        }
        call(&["genpkey", "-algorithm", "ML-DSA-65", "-out", name])
            .context("ML-DSA-65 provisioning requires OpenSSL 3.5 or later")
    };
    generate("ca.key.pem")?;
    // LibreSSL on macOS does not support req -addext on all runner images.
    fs::write(dir.join("issuer.cnf"), "[req]\ndistinguished_name=dn\nx509_extensions=issuer\n[dn]\n[issuer]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")?;
    call(&[
        "req",
        "-new",
        "-sha256",
        "-x509",
        "-key",
        "ca.key.pem",
        "-subj",
        "/CN=sentineld-fleet-ca",
        "-days",
        "365",
        "-out",
        "ca.pem",
        "-config",
        "issuer.cnf",
    ])?;
    fs::remove_file(dir.join("issuer.cnf"))?;
    let mut peers = Vec::new();
    let identities = std::iter::once("hub".to_owned())
        .chain(std::iter::once("admin".to_owned()))
        .chain(hosts.iter().cloned())
        .collect::<Vec<_>>();
    for id in &identities {
        let key = format!("{id}.key.pem");
        let csr = format!("{id}.csr.pem");
        let cert = format!("{id}.cert.pem");
        let subject = format!("/CN={id}");
        generate(&key)?;
        call(&[
            "req", "-new", "-sha256", "-key", &key, "-subj", &subject, "-out", &csr,
        ])?;
        let mut ext =
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n".to_owned();
        if id == "hub" {
            ext.push_str(
                "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,IP:::1,DNS:localhost",
            );
            for name in hub_names {
                ext.push(',');
                if name.parse::<std::net::IpAddr>().is_ok() {
                    ext.push_str("IP:");
                } else {
                    ext.push_str("DNS:");
                }
                ext.push_str(name);
            }
            ext.push('\n');
        } else {
            ext.push_str("extendedKeyUsage=clientAuth\n");
        }
        fs::write(dir.join("identity.ext"), ext)?;
        let validity = days.to_string();
        call(&[
            "x509",
            "-req",
            "-sha256",
            "-in",
            &csr,
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key.pem",
            "-CAcreateserial",
            "-days",
            &validity,
            "-extfile",
            "identity.ext",
            "-out",
            &cert,
        ])?;
        if id != "hub" {
            let cert_bytes = fs::read(dir.join(&cert))?;
            let certificate = CertificateDer::pem_slice_iter(&cert_bytes)
                .next()
                .context("generated certificate absent")??;
            peers.push(FleetPeerConfig {
                host_id: id.clone(),
                cert_sha256: hex::encode(Sha256::digest(certificate.as_ref())),
                role: if id == "admin" {
                    FleetPeerRole::Admin
                } else {
                    FleetPeerRole::Agent
                },
            });
        }
        fs::remove_file(dir.join(csr))?;
    }
    fs::remove_file(dir.join("identity.ext"))?;
    let seed = openssl_bounded(&dir, &["rand", "-hex", "32"], true)?;
    let seed_text = std::str::from_utf8(&seed)?.trim();
    let bytes: [u8; 32] = hex::decode(seed_text)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid generated signing seed"))?;
    let signing = SigningKey::from_bytes(&bytes);
    fs::write(dir.join("recommendations.key"), format!("{seed_text}\n"))?;
    let public_key = hex::encode(signing.verifying_key().to_bytes());
    fs::write(dir.join("recommendations.pub"), format!("{public_key}\n"))?;
    let evidence_key = |id: &str| -> Result<Option<std::path::PathBuf>> {
        if compat_mode {
            return Ok(None);
        }
        let path = dir.join(format!("{id}.evidence.der"));
        let public = sentinel_crypto::evidence::Signer::generate(&path)?;
        fs::write(dir.join(format!("{id}.evidence.pub")), public)?;
        Ok(Some(path))
    };
    let base = FleetConfig {
        evidence_key: evidence_key("hub")?,
        pqc: sentinel_crypto::Policy {
            compat_mode,
            ..Default::default()
        },
        enabled: true,
        host_id: "hub".into(),
        role: FleetRole::Hub,
        ca_file: Some(dir.join("ca.pem")),
        cert_file: Some(dir.join("hub.cert.pem")),
        key_file: Some(dir.join("hub.key.pem")),
        peers: peers.clone(),
        recommendations_public_key: Some(public_key.clone()),
        signing_key_file: Some(dir.join("recommendations.key")),
        ..Default::default()
    };
    fs::write(
        dir.join("hub.fleet.json"),
        serde_json::to_vec_pretty(&base)?,
    )?;
    for host in hosts
        .iter()
        .map(String::as_str)
        .chain(std::iter::once("admin"))
    {
        let config = FleetConfig {
            evidence_key: evidence_key(host)?,
            role: FleetRole::Agent,
            host_id: host.into(),
            hub_url: Some("https://127.0.0.1:9791".into()),
            cert_file: Some(dir.join(format!("{host}.cert.pem"))),
            key_file: Some(dir.join(format!("{host}.key.pem"))),
            peers: vec![],
            signing_key_file: (host == "admin").then(|| dir.join("recommendations.key")),
            ..base.clone()
        };
        fs::write(
            dir.join(format!("{host}.fleet.json")),
            serde_json::to_vec_pretty(&config)?,
        )?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    let mut readme = fs::File::create(dir.join("README.txt"))?;
    writeln!(readme,"Fleet PKI created for {days} days. No services started.\nKeep ca.key.pem and recommendations.key on the operator/hub only.\nEach agent receives only ca.pem, its own cert/key, recommendations.pub and reviewed configuration.\nMerge the JSON fleet object into your daemon [fleet] TOML, updating paths and hub_url.\nHub bind defaults loopback; explicitly choose a fleet interface and matching SAN DNS/IP before deployment.\nCertificates expire automatically; renew, update configured DER certificate pins, then restart to activate/revoke.\nStrict profiles require volatile storage for each identity and its corresponding .evidence.der key. Keep the public evidence key separately for verification. An optional TPM2 RSA-PSS client signer is available; see docs/FLEET.md for its hardware qualification boundary.")?;
    Ok(
        json!({"directory":dir,"hosts":hosts,"certificate_days":days,"hub_names":hub_names,"recommendations_public_key":public_key,"peer_certificate_pins":peers,"services_started":false,"review_required":true}),
    )
}

fn write_tls_private_key(path: &Path) -> Result<()> {
    // Some LibreSSL versions emit a short SEC1 scalar for P-256 keys whose
    // private value starts with zero. The backend requires the fixed-width
    // encoding. Generate explicit P-256 PKCS8 with the already qualified Rust
    // provider; OpenSSL continues to issue certificates with the same policy.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .context("generate fleet TLS key")?;
    let pem = key.serialize_pem();
    let parsed = PrivateKeyDer::from_pem_slice(pem.as_bytes())?;
    rustls::crypto::aws_lc_rs::sign::any_supported_type(&parsed)
        .context("generated fleet TLS key is not supported by the TLS provider")?;
    let parent = path.parent().context("fleet TLS key parent")?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(pem.as_bytes())?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .context("persist new fleet TLS key without replacing existing state")?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn openssl_bounded(directory: &Path, args: &[&str], capture: bool) -> Result<Vec<u8>> {
    let executable = Path::new("/usr/bin/openssl");
    ensure!(
        executable.is_file(),
        "OpenSSL is required at /usr/bin/openssl for fleet provisioning"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            fs::metadata(executable)?.permissions().mode() & 0o022 == 0,
            "OpenSSL executable must not be group/world writable"
        );
    }
    let mut command = Command::new(executable);
    command
        .args(args)
        .current_dir(directory)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null());
    let mut child = command.spawn()?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(
                status.success(),
                "OpenSSL fleet provisioning operation failed"
            );
            break;
        }
        if started.elapsed() > Duration::from_secs(3) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("OpenSSL fleet provisioning deadline exceeded");
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout.take(1025).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 1024, "OpenSSL result exceeded bound");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tls_keys_are_private_pkcs8_and_accepted_by_aws_lc() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["ca.key.pem", "hub.key.pem", "agent.key.pem"] {
            let path = directory.path().join(name);
            write_tls_private_key(&path).unwrap();
            let bytes = fs::read(&path).unwrap();
            let key = PrivateKeyDer::from_pem_slice(&bytes).unwrap();
            assert!(matches!(key, PrivateKeyDer::Pkcs8(_)));
            let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
            assert!(signing
                .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_some());
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let metadata = fs::metadata(&path).unwrap();
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                assert_eq!(metadata.nlink(), 1);
            }
            assert!(write_tls_private_key(&path).is_err());
            assert_eq!(fs::read(path).unwrap(), bytes);
        }
    }
}

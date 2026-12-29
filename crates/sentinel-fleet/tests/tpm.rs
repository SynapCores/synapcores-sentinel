#![cfg(unix)]
use anyhow::{ensure, Result};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use rustls::sign::SigningKey;
use sentinel_core::FleetConfig;
use sentinel_fleet::{bind_hub, provision_with_policy, FleetClient, TpmSigningKey};
use sentinel_store::AuditLog;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
};
use tokio_util::sync::CancellationToken;

fn openssl(directory: &Path, args: &[&str]) -> Result<()> {
    let result = Command::new("openssl")
        .args(args)
        .current_dir(directory)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(result.success(), "OpenSSL test operation failed");
    Ok(())
}

#[tokio::test]
async fn external_signer_proves_possession_in_real_mutual_tls_without_pem_identity() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
    }
    let pki = temp.path().join("pki");
    provision_with_policy(&pki, &["agent-a".into()], &[], 1, true)?;
    openssl(
        &pki,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "rsa.private.pem",
        ],
    )?;
    openssl(
        &pki,
        &[
            "req",
            "-new",
            "-key",
            "rsa.private.pem",
            "-subj",
            "/CN=agent-a",
            "-out",
            "rsa.csr",
        ],
    )?;
    fs::write(pki.join("rsa.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")?;
    openssl(
        &pki,
        &[
            "x509",
            "-req",
            "-in",
            "rsa.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key.pem",
            "-days",
            "1",
            "-extfile",
            "rsa.ext",
            "-out",
            "rsa.cert.pem",
        ],
    )?;
    let python = Command::new("which").arg("python3").output()?;
    let python = std::str::from_utf8(&python.stdout)?.trim();
    ensure!(
        python.starts_with('/'),
        "Python absolute executable required"
    );
    let script = pki.join("mock-tpm2-sign");
    let code = format!(
        r##"#!{python}
import pathlib, subprocess, sys
args=sys.argv[1:]
assert args[0]=='-Q'
assert args[args.index('-g')+1]=='sha256'
assert args[args.index('-s')+1]=='rsapss'
assert args[args.index('-f')+1]=='plain'
context=pathlib.Path(args[args.index('-c')+1])
output=args[args.index('-o')+1]
key=context.read_text().strip()
subprocess.run(['/usr/bin/openssl','dgst','-sha256','-sign',key,'-sigopt','rsa_padding_mode:pss','-sigopt','rsa_pss_saltlen:32','-out',output,args[-1]],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
"##
    );
    fs::write(&script, code)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
    let context = pki.join("fake-tpm.ctx");
    fs::write(
        &context,
        pki.join("rsa.private.pem").to_string_lossy().as_bytes(),
    )?;
    fs::set_permissions(&context, fs::Permissions::from_mode(0o600))?;
    let mut hub: FleetConfig = serde_json::from_slice(&fs::read(pki.join("hub.fleet.json"))?)?;
    hub.bind = "127.0.0.1:0".parse()?;
    let certificate = CertificateDer::pem_slice_iter(&fs::read(pki.join("rsa.cert.pem"))?)
        .next()
        .unwrap()?;
    hub.peers
        .iter_mut()
        .find(|p| p.host_id == "agent-a")
        .unwrap()
        .cert_sha256 = hex::encode(Sha256::digest(certificate.as_ref()));
    let bound = bind_hub(&hub, &temp.path().join("hub-state")).await?;
    let url = format!("https://{}", bound.local_addr()?);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(bound.run(shutdown.clone()));
    let mut client: FleetConfig =
        serde_json::from_slice(&fs::read(pki.join("agent-a.fleet.json"))?)?;
    client.hub_url = Some(url);
    client.cert_file = Some(pki.join("rsa.cert.pem"));
    client.key_provider = "tpm2".into();
    client.key_file = None;
    client.tpm2_sign_path = Some(script);
    client.tpm2_key_context = Some(context);
    sentinel_fleet::validate_config(&client)?;
    let signing = TpmSigningKey::from_config(&client)?;
    assert!(signing
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
        .is_none());
    let signer = signing
        .choose_scheme(&[rustls::SignatureScheme::RSA_PSS_SHA256])
        .unwrap();
    assert!(signer.sign(&vec![0; 16 * 1024 + 1]).is_err());
    let mut source = AuditLog::open(&temp.path().join("source"), 65536)?;
    let entry = source.append(json!({"type":"test","signer":"external-non-PEM"}))?;
    let receipt = FleetClient::new(&client)?
        .write_records("agent-a", &[entry])
        .await?;
    assert_eq!(receipt.seq, 1);
    shutdown.cancel();
    task.await??;
    Ok(())
}

#[test]
fn tpm_signer_rejects_unsafe_executable_and_bounds_a_hung_tool() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700))?;
    }
    let context = temp.path().join("object.ctx");
    fs::write(&context, b"opaque context")?;
    fs::set_permissions(&context, fs::Permissions::from_mode(0o600))?;
    let executable = temp.path().join("signer");
    fs::write(&executable, b"#!/bin/sh\nexec /bin/sleep 20\n")?;
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o777))?;
    let config = FleetConfig {
        key_provider: "tpm2".into(),
        tpm2_key_context: Some(context),
        tpm2_sign_path: Some(executable.clone()),
        ..Default::default()
    };
    assert!(TpmSigningKey::from_config(&config).is_err());
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))?;
    let key = TpmSigningKey::from_config(&config)?;
    let signer = key
        .choose_scheme(&[rustls::SignatureScheme::RSA_PSS_SHA256])
        .unwrap();
    let started = std::time::Instant::now();
    assert!(signer.sign(b"TLS CertificateVerify message").is_err());
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    Ok(())
}

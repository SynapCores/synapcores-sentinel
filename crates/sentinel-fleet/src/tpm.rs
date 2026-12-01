//! Optional non-exporting RSA-PSS client identity. Only the TLS message is sent
//! to a fixed tpm2_sign executable; no PEM private key is read or exported.
use anyhow::{ensure, Context, Result};
use rustls::{
    sign::{Signer, SigningKey},
    SignatureAlgorithm, SignatureScheme,
};
use sentinel_core::FleetConfig;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Debug)]
pub struct TpmSigningKey {
    executable: PathBuf,
    context: PathBuf,
    busy: Arc<Mutex<()>>,
}
impl TpmSigningKey {
    pub fn from_config(config: &FleetConfig) -> Result<Self> {
        let configured = config
            .tpm2_sign_path
            .as_ref()
            .context("tpm2_sign_path required for TPM identity")?;
        ensure!(configured.is_absolute(), "tpm2_sign_path must be absolute");
        let executable = configured.canonicalize()?;
        let metadata = fs::metadata(&executable)?;
        ensure!(
            metadata.is_file(),
            "TPM signer must be a regular executable"
        );
        let context = config
            .tpm2_key_context
            .as_ref()
            .context("tpm2_key_context required")?;
        ensure!(context.is_absolute(), "TPM context path must be absolute");
        crate::private_file(context, 64 * 1024)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let ctx = fs::metadata(context)?;
            ensure!(
                metadata.permissions().mode() & 0o022 == 0
                    && metadata.permissions().mode() & 0o111 != 0,
                "TPM signer must be executable and not group/world writable"
            );
            ensure!(
                metadata.uid() == 0 || metadata.uid() == ctx.uid(),
                "TPM signer owner must be root or context owner"
            );
        }
        Ok(Self {
            executable,
            context: context.clone(),
            busy: Arc::default(),
        })
    }
}
impl SigningKey for TpmSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::RSA_PSS_SHA256)
            .then(|| Box::new(self.clone()) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}
impl Signer for TpmSigningKey {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::RSA_PSS_SHA256
    }
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        self.sign_bounded(message)
            .map_err(|_| rustls::Error::General("bounded TPM2 RSA-PSS signing failed".into()))
    }
}
impl TpmSigningKey {
    fn sign_bounded(&self, message: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            message.len() <= 16 * 1024,
            "TLS signing message exceeds limit"
        );
        let _busy = self
            .busy
            .try_lock()
            .map_err(|_| anyhow::anyhow!("TPM signer busy"))?;
        let temporary = tempfile::Builder::new().prefix("sentinel-tpm-").tempdir()?;
        let input = temporary.path().join("message");
        let output = temporary.path().join("signature");
        for path in [&input, &output] {
            let mut options = OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(path)?;
            if path == &input {
                file.write_all(message)?;
            }
        }
        let mut child = Command::new(&self.executable)
            .arg("-Q")
            .arg("-c")
            .arg(&self.context)
            .args(["-g", "sha256", "-s", "rsapss", "-f", "plain", "-o"])
            .arg(&output)
            .arg(&input)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(status.success(), "TPM signer rejected message");
                break;
            }
            if start.elapsed() > Duration::from_secs(3) {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("TPM signer deadline exceeded");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let signature = crate::private_file(&output, 1024)?;
        ensure!(
            (256..=1024).contains(&signature.len()),
            "invalid TPM RSA signature length"
        );
        Ok(signature)
    }
}

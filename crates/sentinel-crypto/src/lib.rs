#![forbid(unsafe_code)]
use anyhow::{ensure, Context, Result};
use rustls::{
    crypto::{
        aws_lc_rs::{self, kx_group},
        CryptoProvider,
    },
    SignatureScheme,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
pub mod evidence;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub compat_mode: bool,
    pub hybrid_required: bool,
    pub preferred_group: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_alternate_hybrid: bool,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            allow_alternate_hybrid: false,
            compat_mode: false,
            hybrid_required: true,
            preferred_group: if cfg!(feature = "fips") {
                "secp256r1MLKEM768"
            } else {
                "X25519MLKEM768"
            }
            .into(),
        }
    }
}

pub const fn fips_build() -> bool {
    cfg!(feature = "fips")
}

pub const BACKEND: &str = if cfg!(feature = "fips") {
    "aws-lc-rs FIPS build (validation unverified)"
} else {
    "aws-lc-rs (non-FIPS)"
};

impl Policy {
    pub fn provider(&self) -> Result<Arc<CryptoProvider>> {
        ensure!(self.version == 1, "unsupported fleet policy version");
        ensure!(
            self.hybrid_required || self.compat_mode,
            "classical fallback requires explicit compatibility mode"
        );
        let mut p = aws_lc_rs::default_provider();
        let hybrid = match self.preferred_group.as_str() {
            "X25519MLKEM768" => kx_group::X25519MLKEM768,
            "secp256r1MLKEM768" => kx_group::SECP256R1MLKEM768,
            _ => anyhow::bail!("unsupported hybrid group"),
        };
        p.kx_groups = vec![hybrid];
        if self.allow_alternate_hybrid {
            p.kx_groups
                .push(if self.preferred_group == "X25519MLKEM768" {
                    kx_group::SECP256R1MLKEM768
                } else {
                    kx_group::X25519MLKEM768
                });
        }
        if !self.hybrid_required {
            if !cfg!(feature = "fips") {
                p.kx_groups.push(kx_group::X25519);
            }
            p.kx_groups.push(kx_group::SECP256R1);
        }
        if !self.compat_mode {
            let algs = &mut p.signature_verification_algorithms;
            let i = algs
                .mapping
                .iter()
                .position(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
                .context("ML-DSA-65 unavailable")?;
            algs.mapping = &algs.mapping[i..=i];
            algs.all = algs.mapping[0].1;
        }
        #[cfg(feature = "fips")]
        ensure!(p.fips(), "requested policy is unavailable in FIPS mode");
        Ok(Arc::new(p))
    }
    pub fn check_key(&self, key: &rustls::pki_types::PrivateKeyDer<'_>) -> Result<()> {
        if !self.compat_mode {
            let signer = aws_lc_rs::sign::any_supported_type(key)?;
            ensure!(
                signer
                    .choose_scheme(&[SignatureScheme::ML_DSA_65])
                    .is_some(),
                "strict fleet authentication requires ML-DSA-65"
            );
        }
        Ok(())
    }
}

#[test]
fn strict_default() {
    let p = Policy::default().provider().unwrap();
    assert_eq!(p.kx_groups.len(), 1);
    #[cfg(not(feature = "fips"))]
    assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    #[cfg(feature = "fips")]
    assert!(p.fips());
    assert_eq!(
        p.signature_verification_algorithms.supported_schemes(),
        [SignatureScheme::ML_DSA_65]
    );
    assert!(Policy {
        hybrid_required: false,
        ..Default::default()
    }
    .provider()
    .is_err());
}

pub fn require_volatile(path: &std::path::Path) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let fs = rustix::fs::fstatfs(std::fs::File::open(path)?)?;
        anyhow::ensure!(fs.f_type==0x01021994 || fs.f_type as u32==0x858458f6,"strict fleet credentials require tmpfs or ramfs (e.g. systemd LoadCredentialEncrypted)");
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    anyhow::bail!(
        "strict provisioning requires Linux volatile credential storage: {}",
        path.display()
    )
}

//! Configuration for Sentinel's private, owned SynapCores backend.

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::PathBuf};

/// The engine version whose startup and authentication contracts are qualified.
pub const MANAGED_ENGINE_VERSION: &str = "2.5.1-ce";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManagedBackendConfig {
    pub enabled: bool,
    /// An explicitly supplied portable engine; otherwise use the verified cache.
    pub engine_bin: Option<PathBuf>,
    /// Private provider credential file. Its value is never stored in TOML.
    pub api_key_file: Option<PathBuf>,
    pub provider: String,
    pub model: String,
    pub download_if_missing: bool,
    /// Optional operator-owned loopback compatibility adapter, including `/v1`.
    pub provider_base_url: Option<String>,
}

impl Default for ManagedBackendConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            engine_bin: None,
            api_key_file: None,
            provider: "openai".into(),
            model: "gpt-6.2-astra".into(),
            download_if_missing: true,
            provider_base_url: None,
        }
    }
}

impl ManagedBackendConfig {
    /// The qualified engine's SQL OpenAI dispatcher ignores `base_url`. Its
    /// Anthropic-compatible dispatcher preserves it, so a private local
    /// adapter uses that wire format while the actual provider stays OpenAI.
    pub fn uses_openai_compat_adapter(&self) -> bool {
        self.provider == "openai"
            && self.provider_base_url.as_ref().is_some_and(|base| {
                url::Url::parse(base).ok().is_some_and(|url| {
                    url.scheme() == "http"
                        && url
                            .host_str()
                            .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                            .is_some_and(|ip| ip.is_loopback())
                })
            })
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            matches!(self.provider.as_str(), "openai" | "anthropic"),
            "managed_backend.provider must be openai or anthropic"
        );
        ensure!(
            !self.model.is_empty()
                && self.model.len() <= 128
                && self
                    .model
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:-/".contains(&byte)),
            "invalid managed_backend.model"
        );
        if self.enabled {
            ensure!(
                self.api_key_file.is_some(),
                "managed_backend.api_key_file is required; supply a private provider key file"
            );
        }
        if let Some(value) = &self.provider_base_url {
            let url = url::Url::parse(value)?;
            let loopback = url
                .host_str()
                .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                .is_some_and(|ip| ip.is_loopback());
            let official = (self.provider == "openai" && url.host_str() == Some("api.openai.com"))
                || (self.provider == "anthropic" && url.host_str() == Some("api.anthropic.com"));
            ensure!(
                url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && matches!(url.path(), "" | "/" | "/v1" | "/v1/")
                    && ((url.scheme() == "http" && loopback)
                        || (url.scheme() == "https" && official)),
                "managed_backend.provider_base_url must be an official HTTPS provider origin or a literal loopback adapter"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_provider_does_not_send_keys_to_arbitrary_origins() {
        for value in [
            "http://localhost:9999/v1",
            "https://untrusted.example/v1",
            "http://192.0.2.1/v1",
            "https://user:secret@api.openai.com/v1",
            "http://127.0.0.1:9999/v1?secret=value",
        ] {
            let config = ManagedBackendConfig {
                provider_base_url: Some(value.into()),
                ..Default::default()
            };
            assert!(config.validate().is_err(), "accepted {value}");
        }
        for value in ["https://api.openai.com/v1", "http://127.0.0.1:9999/v1"] {
            let config = ManagedBackendConfig {
                provider_base_url: Some(value.into()),
                ..Default::default()
            };
            assert!(config.validate().is_ok());
        }
    }
}

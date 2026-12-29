#![forbid(unsafe_code)]
//! Read-only inventory and operator-configured loopback observations.
pub mod cbom;
mod discovery;
pub mod materials;
pub mod probe;
mod readiness;
pub mod services;
pub use discovery::{discover, discover_with, Discovery};
pub use readiness::{readiness, Readiness};
use serde::Serialize;
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub const REVISION: &str = "2024-08-13.1";
pub const SCOPE: &str =
    "Declarations never earn protection credit. Fleet TLS evidence is limited to the supplied observation. FIPS validation is unverified.";
#[derive(Serialize)]
pub struct Standard {
    pub id: &'static str,
    pub family: &'static str,
    pub purpose: &'static str,
    pub source: &'static str,
    pub parameters: &'static [&'static str],
}
pub static STANDARDS: [Standard; 3] = [
    Standard {
        id: "FIPS 203",
        family: "ML-KEM",
        purpose: "key establishment",
        source: "https://doi.org/10.6028/NIST.FIPS.203",
        parameters: &["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
    },
    Standard {
        id: "FIPS 204",
        family: "ML-DSA",
        purpose: "digital signature",
        source: "https://doi.org/10.6028/NIST.FIPS.204",
        parameters: &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
    },
    Standard {
        id: "FIPS 205",
        family: "SLH-DSA",
        purpose: "digital signature",
        source: "https://doi.org/10.6028/NIST.FIPS.205",
        parameters: &[
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHA2-192s",
            "SLH-DSA-SHA2-192f",
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHA2-256f",
            "SLH-DSA-SHAKE-128s",
            "SLH-DSA-SHAKE-128f",
            "SLH-DSA-SHAKE-192s",
            "SLH-DSA-SHAKE-192f",
            "SLH-DSA-SHAKE-256s",
            "SLH-DSA-SHAKE-256f",
        ],
    },
];

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    StandardParameter,
    Hybrid,
    Classical,
    Unknown,
}
#[derive(Debug, Serialize)]
pub struct Asset {
    pub method: &'static str,
    pub service: Option<&'static str>,
    pub attribution: Option<&'static str>,
    pub source: String,
    pub line: Option<usize>,
    pub directive: String,
    pub algorithm: String,
    pub class: Class,
    pub parameter: Option<&'static str>,
    pub standard: Option<&'static str>,
}

pub fn identify(name: &str) -> Asset {
    let mut asset = Asset {
        method: "argument",
        service: None,
        attribution: None,
        source: "argument".into(),
        line: None,
        directive: "algorithm".into(),
        algorithm: name.into(),
        class: Class::Unknown,
        parameter: None,
        standard: None,
    };
    let lower = name.to_ascii_lowercase();
    let hybrid = match lower.as_str() {
        "mlkem768x25519-sha256" | "x25519mlkem768" | "secp256r1mlkem768" => Some("ML-KEM-768"),
        "secp384r1mlkem1024" => Some("ML-KEM-1024"),
        _ => None,
    };
    for s in &STANDARDS {
        for &p in s.parameters {
            if hybrid == Some(p)
                || p.eq_ignore_ascii_case(name)
                || p.replace('-', "").eq_ignore_ascii_case(name)
            {
                asset.class = if hybrid.is_some() {
                    Class::Hybrid
                } else {
                    Class::StandardParameter
                };
                asset.parameter = Some(p);
                asset.standard = Some(s.id);
                return asset;
            }
        }
    }
    asset.class = match lower.as_str() {
        "ssh-rsa"
        | "rsa"
        | "rsa-sha2-256"
        | "rsa-sha2-512"
        | "ssh-ed25519"
        | "ed25519"
        | "ecdsa"
        | "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp521"
        | "x25519"
        | "x448"
        | "p-256"
        | "p-384"
        | "p-521"
        | "secp256r1"
        | "prime256v1"
        | "secp384r1"
        | "secp521r1"
        | "curve25519-sha256"
        | "curve25519-sha256@libssh.org"
        | "ecdh-sha2-nistp256"
        | "ecdh-sha2-nistp384"
        | "ecdh-sha2-nistp521"
        | "diffie-hellman-group14-sha256" => Class::Classical,
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => Class::Hybrid,
        _ => Class::Unknown,
    };
    asset
}

#[derive(Debug, Serialize)]
pub struct CertificateReference {
    pub service: &'static str,
    pub method: &'static str,
    pub source: String,
    pub line: usize,
    pub path: String,
}

pub fn inventory(path: &Path) -> io::Result<Vec<Asset>> {
    inventory_with_references(path).map(|(assets, _)| assets)
}

pub fn inventory_with_references(
    path: &Path,
) -> io::Result<(Vec<Asset>, Vec<CertificateReference>)> {
    let mut refs = Vec::new();
    const LIMIT: u64 = 256 * 1024;
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("expected regular configuration file"));
    }
    let mut text = String::new();
    File::open(path)?
        .take(LIMIT + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > LIMIT {
        return Err(io::Error::other("configuration exceeds 256 KiB"));
    }
    let mut assets = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((key, value)) = line.split_once([' ', '\t', '=']) else {
            continue;
        };
        let mut directive = key.to_ascii_lowercase();
        let (service, attribution) = if let Some(name) = services::source_service(path) {
            (Some(name), Some("configuration_path"))
        } else {
            let service = match directive.as_str() {
                "ssl_conf_command" | "ssl_ecdh_curve" => Some("nginx"),
                "sslopensslconfcmd" => Some("apache"),
                "tls-groups" => Some("openvpn"),
                "kexalgorithms"
                | "hostkeyalgorithms"
                | "casignaturealgorithms"
                | "pubkeyacceptedalgorithms" => Some("ssh"),
                _ => None,
            };
            (service, service.map(|_| "directive_family"))
        };
        let mut value = value
            .trim()
            .trim_start_matches('=')
            .trim()
            .trim_end_matches(';')
            .trim();
        // Record literal certificate references only. A declaration cannot
        // authorize us to open another file or expand arbitrary variables.
        let cert_service = match directive.as_str() {
            "ssl_certificate" => Some("nginx"),
            "sslcertificatefile" => Some("apache"),
            "cert" if service == Some("openvpn") => Some("openvpn"),
            _ => None,
        };
        if let Some(name) = cert_service {
            let literal = value.trim_matches('"');
            if literal.starts_with('/')
                && literal.len() <= 512
                && literal
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_./+".contains(&b))
            {
                if refs.len() >= 128 {
                    return Err(io::Error::other("too many certificate references"));
                }
                refs.push(CertificateReference {
                    service: name,
                    method: "declared",
                    source: path.display().to_string(),
                    line: i + 1,
                    path: literal.into(),
                });
            }
            continue;
        }
        if matches!(directive.as_str(), "ssl_conf_command" | "sslopensslconfcmd") {
            let Some((option, list)) = value.split_once(char::is_whitespace) else {
                continue;
            };
            let option = option.to_ascii_lowercase();
            if !matches!(
                option.as_str(),
                "groups" | "curves" | "signaturealgorithms" | "clientsignaturealgorithms"
            ) {
                continue;
            }
            directive = option;
            value = list.trim();
        }
        let separator = match directive.as_str() {
            "kexalgorithms"
            | "hostkeyalgorithms"
            | "pubkeyacceptedalgorithms"
            | "casignaturealgorithms" => ',',
            "ssl_ecdh_curve"
            | "groups"
            | "curves"
            | "signaturealgorithms"
            | "clientsignaturealgorithms"
            | "tls-groups" => ':',
            _ => continue,
        };
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        // Removed algorithms are not positive declarations.
        if value.starts_with('-') {
            continue;
        }
        for name in value
            .trim_start_matches(['+', '^'])
            .split(separator)
            .map(str::trim)
        {
            if assets.len() >= 4096 {
                return Err(io::Error::other("too many declarations"));
            }
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_@.*?".contains(&b))
            {
                return Err(io::Error::other(format!(
                    "unsupported declaration at line {}",
                    i + 1
                )));
            }
            assets.push(Asset {
                method: "declared",
                service,
                attribution,
                source: path.display().to_string(),
                line: Some(i + 1),
                directive: directive.clone(),
                ..identify(name)
            });
        }
    }
    Ok((assets, refs))
}

#[derive(Serialize)]
pub struct Finding<'a> {
    pub evidence: &'a Asset,
    pub disposition: &'static str,
    pub action: &'static str,
}

pub fn assess(asset: &Asset) -> Finding<'_> {
    let mismatch = match asset.directive.as_str() {
        "kexalgorithms" | "ssl_ecdh_curve" | "groups" | "curves" | "tls-groups" => {
            matches!(asset.standard, Some("FIPS 204" | "FIPS 205"))
        }
        "hostkeyalgorithms"
        | "pubkeyacceptedalgorithms"
        | "casignaturealgorithms"
        | "signaturealgorithms"
        | "clientsignaturealgorithms" => {
            asset.standard == Some("FIPS 203") || asset.class == Class::Hybrid
        }
        _ => false,
    };
    let (disposition, action) = match asset.class {
        _ if mismatch => (
            "purpose_mismatch",
            "Check the directive. Key establishment and signatures have different roles.",
        ),
        Class::Classical => (
            "migration_review",
            "Review migration requirements and peer compatibility.",
        ),
        Class::Hybrid => (
            "hybrid_review",
            "Verify the protocol profile and negotiated group independently.",
        ),
        Class::Unknown => (
            "unknown",
            "Collect provider documentation and resolve the identifier.",
        ),
        Class::StandardParameter => (
            "parameter_match",
            "Verify protocol support, actual usage and module validation independently.",
        ),
    };
    Finding {
        evidence: asset,
        disposition,
        action,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn registry_roundtrip() {
        let mut seen = std::collections::BTreeSet::new();
        for s in &STANDARDS {
            for &p in s.parameters {
                assert!(seen.insert(p));
                assert_eq!(identify(p).standard, Some(s.id));
                assert_eq!(identify(p).parameter, Some(p));
            }
        }
        assert_eq!(seen.len(), 18);
    }
    #[test]
    fn conservative_matches() {
        for name in [
            "Kyber768",
            "ML-KEM-999",
            "ML-DSA",
            "*",
            "unknown-ML-KEM-768",
        ] {
            assert_eq!(assess(&identify(name)).disposition, "unknown");
        }
        assert_eq!(identify("sntrup761x25519-sha512").standard, None);
        assert_eq!(identify("X25519MLKEM768").parameter, Some("ML-KEM-768"));
        assert_eq!(
            assess(&identify("ssh-ed25519")).disposition,
            "migration_review"
        );
    }
}

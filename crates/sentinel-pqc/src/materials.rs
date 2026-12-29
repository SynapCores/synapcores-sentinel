//! Public X.509 metadata and the provider set reported by the system OpenSSL CLI.
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    process::Command,
};
use time::format_description::well_known::Rfc3339;
use x509_parser::{parse_x509_certificate, pem::Pem};

#[derive(Serialize)]
pub struct Certificate {
    pub source: String,
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub public_key_algorithm: String,
    pub signature_algorithm: String,
    pub public_key_oid: String,
    pub signature_oid: String,
    pub time_valid: bool,
}

fn algorithm(oid: &x509_parser::der_parser::oid::Oid<'_>) -> String {
    use x509_parser::objects::{oid2sn, oid_registry};
    let id = oid.to_id_string();
    // NIST CSOR KEM and signature arcs. Preserve unknown OIDs verbatim.
    if let Some((arc, number)) = id.rsplit_once('.') {
        let parameter = match (arc, number.parse::<usize>()) {
            ("2.16.840.1.101.3.4.4", Ok(i @ 1..=3)) => Some(crate::STANDARDS[0].parameters[i - 1]),
            ("2.16.840.1.101.3.4.3", Ok(i @ 17..=19)) => {
                Some(crate::STANDARDS[1].parameters[i - 17])
            }
            ("2.16.840.1.101.3.4.3", Ok(i @ 20..=31)) => {
                Some(crate::STANDARDS[2].parameters[i - 20])
            }
            _ => None,
        };
        if let Some(name) = parameter {
            return name.to_owned();
        }
    }
    oid2sn(oid, oid_registry()).map(str::to_owned).unwrap_or(id)
}

pub(crate) fn certificate(path: &Path, data: &[u8]) -> io::Result<Certificate> {
    let (tail, c) =
        parse_x509_certificate(data).map_err(|_| io::Error::other("invalid X.509 DER"))?;
    if !tail.is_empty() {
        return Err(io::Error::other("trailing certificate data"));
    }
    let v = c.validity();
    Ok(Certificate {
        source: path.display().to_string(),
        sha256: hex::encode(Sha256::digest(data)),
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        not_before: v
            .not_before
            .to_datetime()
            .format(&Rfc3339)
            .map_err(io::Error::other)?,
        not_after: v
            .not_after
            .to_datetime()
            .format(&Rfc3339)
            .map_err(io::Error::other)?,
        time_valid: v.is_valid(),
        public_key_algorithm: algorithm(&c.public_key().algorithm.algorithm),
        signature_algorithm: algorithm(&c.signature_algorithm.algorithm),
        public_key_oid: c.public_key().algorithm.algorithm.to_id_string(),
        signature_oid: c.signature_algorithm.algorithm.to_id_string(),
    })
}

pub fn certificates(path: &Path) -> io::Result<Vec<Certificate>> {
    const MAX: u64 = 2 * 1024 * 1024;
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::other("expected regular file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX {
        return Err(io::Error::other("certificate file exceeds 2 MiB"));
    }
    if bytes.first() == Some(&0x30) {
        return Ok(vec![certificate(path, &bytes)?]);
    }
    let mut out = Vec::new();
    for block in Pem::iter_from_buffer(&bytes) {
        let pem = block.map_err(|_| io::Error::other("malformed PEM"))?;
        if pem.label != "CERTIFICATE" || out.len() >= 512 {
            return Err(io::Error::other("expected up to 512 certificates only"));
        }
        out.push(certificate(path, &pem.contents)?);
    }
    if out.is_empty() {
        return Err(io::Error::other("no certificates found"));
    }
    Ok(out)
}

#[derive(Serialize)]
pub struct Provider {
    pub name: String,
    pub version: Option<String>,
    pub status: Option<String>,
}

fn parse_providers(text: &str) -> Vec<Provider> {
    let mut providers: Vec<Provider> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line
            .strip_prefix("  ")
            .filter(|v| !v.is_empty() && !v.starts_with(' '))
        {
            providers.push(Provider {
                name: name.to_owned(),
                version: None,
                status: None,
            });
        } else if let Some(p) = providers.last_mut() {
            if let Some(version) = line.strip_prefix("    version: ") {
                p.version = Some(version.into())
            }
            if let Some(status) = line.strip_prefix("    status: ") {
                p.status = Some(status.into())
            }
        }
    }
    providers
}

pub fn providers() -> io::Result<Vec<Provider>> {
    #[cfg(target_os = "linux")]
    let mut command = {
        let mut cmd = Command::new("/usr/bin/timeout");
        cmd.args(["-k", "1", "5", "/usr/bin/openssl"]);
        cmd
    };
    #[cfg(not(target_os = "linux"))]
    let mut command = Command::new("/usr/bin/openssl");
    let result = command.env_clear().args(["list", "-providers"]).output()?;
    let found = parse_providers(&String::from_utf8_lossy(&result.stdout));
    if !result.status.success() || found.is_empty() {
        return Err(io::Error::other("provider listing unavailable"));
    }
    Ok(found)
}

#[derive(Serialize, Default)]
pub struct Materials {
    pub certificates: Vec<Certificate>,
    pub certificate_errors: Vec<PathBuf>,
    pub openssl_providers: Vec<Provider>,
    pub provider_unavailable: bool,
}

pub fn discover(extra: &[PathBuf]) -> Materials {
    let mut result = Materials::default();
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/cert.pem",
        "/etc/ssl/certs/ssl-cert-snakeoil.pem",
    ]
    .iter()
    .map(Path::new)
    .chain(extra.iter().map(PathBuf::as_path))
    {
        match certificates(path) {
            Ok(mut certs) => result.certificates.append(&mut certs),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !extra.iter().any(|p| p == path) => {}
            Err(_) => result.certificate_errors.push(path.to_owned()),
        }
    }
    match providers() {
        Ok(list) => result.openssl_providers = list,
        Err(_) => result.provider_unavailable = true,
    }
    result
}

#[test]
fn multiple_providers() {
    let list=parse_providers("Providers:\n  default\n    version: 3.5\n    status: active\n  legacy\n    status: inactive");
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].version.as_deref(), Some("3.5"));
    assert_eq!(list[1].name, "legacy");
}

#[test]
fn nist_certificate_identifiers() {
    use x509_parser::der_parser::oid::Oid;
    for (arc, index, expected) in [
        (4, 2, "ML-KEM-768"),
        (3, 18, "ML-DSA-65"),
        (3, 20, "SLH-DSA-SHA2-128s"),
        (3, 31, "SLH-DSA-SHAKE-256f"),
    ] {
        let oid = Oid::from(&[2, 16, 840, 1, 101, 3, 4, arc, index]).unwrap();
        assert_eq!(algorithm(&oid), expected);
    }
}

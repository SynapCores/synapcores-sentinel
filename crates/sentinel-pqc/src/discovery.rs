use super::{inventory_with_references, Asset, CertificateReference};
use serde::Serialize;
use std::{fs, io, path::Path};

#[derive(Default)]
pub struct Discovery {
    pub assets: Vec<Asset>,
    pub certificate_references: Vec<CertificateReference>,
    pub sources: Vec<Source>,
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct Source {
    pub path: String,
    pub status: &'static str,
    pub declarations: usize,
}

pub fn discover() -> Discovery {
    discover_with(&[])
}

pub fn discover_with(extra: &[std::path::PathBuf]) -> Discovery {
    scan(Path::new("/etc"), extra)
}

fn scan(root: &Path, extra: &[std::path::PathBuf]) -> Discovery {
    let mut result = Discovery::default();
    let mut files = [
        "ssh/sshd_config",
        "ssh/ssh_config",
        "nginx/nginx.conf",
        "apache2/apache2.conf",
        "httpd/conf/httpd.conf",
        "openvpn/server.conf",
        "ssl/openssl.cnf",
    ]
    .map(|p| root.join(p))
    .to_vec();
    for dir in [
        "ssh/sshd_config.d",
        "ssh/ssh_config.d",
        "nginx/conf.d",
        "apache2/conf-enabled",
        "httpd/conf.d",
        "openvpn/server",
    ]
    .into_iter()
    .map(|dir| root.join(dir))
    .chain(extra.iter().cloned())
    {
        let path = dir;
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                result.sources.push(Source {
                    path: path.display().to_string(),
                    status: "unreadable",
                    declarations: 0,
                });
                continue;
            }
        };
        for (i, entry) in entries.enumerate() {
            if i >= 128 {
                result.truncated = true;
                break;
            }
            let Ok(entry) = entry else {
                result.truncated = true;
                continue;
            };
            let file = entry.path();
            if file.extension().is_some_and(|ext| ext == "conf") {
                files.push(file)
            }
        }
    }
    files.sort();
    files.dedup();
    result.truncated |= files.len() > 64;
    for file in files.into_iter().take(64) {
        let (status, count) = match inventory_with_references(&file) {
            Ok((assets, refs)) => {
                let remaining = 256 - result.certificate_references.len();
                result.truncated |= refs.len() > remaining;
                result
                    .certificate_references
                    .extend(refs.into_iter().take(remaining));
                if result.assets.len() + assets.len() > 8192 {
                    result.truncated = true;
                    break;
                }
                let count = assets.len();
                result.assets.extend(assets);
                ("read", count)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => ("unreadable_or_unsupported", 0),
        };
        result.sources.push(Source {
            path: file.display().to_string(),
            status,
            declarations: count,
        });
    }
    result
}

#[test]
fn local_files_and_dropins() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("nginx/conf.d")).unwrap();
    fs::write(root.join("nginx/conf.d/site.conf"),"ssl_conf_command Groups X25519MLKEM768:X25519;\nssl_conf_command SignatureAlgorithms ML-DSA-65;\nssl_certificate_key /private;").unwrap();
    fs::write(
        root.join("nginx/conf.d/bad.conf"),
        "ssl_ecdh_curve invalid value;",
    )
    .unwrap();
    fs::write(root.join("nginx/conf.d/key.pem"), "Groups X25519").unwrap();
    let scan = scan(root, &[]);
    assert_eq!(scan.sources.len(), 2);
    assert_eq!(scan.sources[0].status, "unreadable_or_unsupported");
    assert_eq!(scan.assets.len(), 3);
    assert_eq!(super::readiness(&scan.assets).score, None);
}

#[test]
fn certificate_links_do_not_read_keys_or_expand_variables() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("nginx.conf");
    fs::write(&config,"ssl_certificate_key /secret/file;\nssl_certificate /absent/chain.pem;\nssl_certificate /etc/$host.pem;\nssl_ecdh_curve X25519;").unwrap();
    let (assets, refs) = inventory_with_references(&config).unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].line, 2);
    assert_eq!(refs[0].service, "nginx");
    assert_eq!(assets[0].service, Some("nginx"));
    assert_eq!(assets[0].line, Some(4));
}

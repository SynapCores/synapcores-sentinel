//! Passive local attribution. Never follow command-line paths or initiate connections.
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::{Duration, Instant},
};

#[derive(Default, Serialize)]
pub struct Services {
    pub partial: bool,
    pub inaccessible: usize,
    pub truncated: bool,
    pub processes: Vec<Service>,
}
#[derive(Serialize)]
pub struct Service {
    pub service: &'static str,
    pub pid: u32,
    pub method: &'static str,
    pub listeners: BTreeSet<SocketAddr>,
    pub libraries: Option<BTreeSet<&'static str>>,
}

pub fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().chars().take(128).collect())
        .unwrap_or_else(|_| "unknown".into())
}

pub fn source_service(path: &Path) -> Option<&'static str> {
    if path.starts_with("/etc/ssh/sshd_config.d") || path.ends_with("sshd_config") {
        Some("sshd")
    } else if path.starts_with("/etc/ssh/ssh_config.d") || path.ends_with("ssh_config") {
        Some("ssh-client")
    } else if path.starts_with("/etc/nginx") || path.ends_with("nginx.conf") {
        Some("nginx")
    } else if path.starts_with("/etc/apache2")
        || path.starts_with("/etc/httpd")
        || path.ends_with("httpd.conf")
    {
        Some("apache")
    } else if path.starts_with("/etc/openvpn") {
        Some("openvpn")
    } else if path.ends_with("openssl.cnf") {
        Some("openssl")
    } else {
        None
    }
}

fn known(exe: &str) -> Option<&'static str> {
    Some(match exe {
        "sshd" | "sshd-session" => "sshd",
        "nginx" => "nginx",
        "httpd" | "apache2" => "apache",
        "openvpn" => "openvpn",
        "sentineld" => "sentineld",
        "haproxy" => "haproxy",
        "caddy" => "caddy",
        "envoy" => "envoy",
        "stunnel" | "stunnel4" => "stunnel",
        "postgres" => "postgres",
        "mysqld" | "mariadbd" => "mysql",
        "redis-server" => "redis",
        _ => return None,
    })
}

fn socket(line: &str) -> Option<(u64, SocketAddr)> {
    let mut cols = line.split_whitespace();
    let (ip, port) = cols.nth(1)?.split_once(':')?;
    if cols.nth(1)? != "0A" {
        return None;
    }
    let inode = cols.nth(5)?.parse().ok()?;
    if inode == 0 || !ip.is_ascii() {
        return None;
    }
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let addr = match ip.len() {
        8 => IpAddr::from(word(ip)?),
        32 => {
            let mut octets = [0; 16];
            for i in 0..4 {
                octets[i * 4..i * 4 + 4].copy_from_slice(&word(&ip[i * 8..i * 8 + 8])?);
            }
            IpAddr::from(octets)
        }
        _ => return None,
    };
    Some((
        inode,
        SocketAddr::new(addr, u16::from_str_radix(port, 16).ok()?),
    ))
}

fn text(path: &Path, limit: u64) -> Option<String> {
    let mut s = String::new();
    fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_string(&mut s)
        .ok()?;
    (s.len() as u64 <= limit).then_some(s)
}

impl Services {
    pub fn local() -> Self {
        Self::scan(Path::new("/proc"))
    }
    fn scan(root: &Path) -> Self {
        let deadline = Instant::now() + Duration::from_millis(650);
        let mut found = Self::default();
        let mut sockets = BTreeMap::new();
        for name in ["net/tcp", "net/tcp6"] {
            if let Some(rows) = text(&root.join(name), 1024 * 1024) {
                sockets.extend(rows.lines().skip(1).filter_map(socket));
            } else {
                found.partial = true;
            }
        }
        let Ok(entries) = fs::read_dir(root) else {
            return Self {
                partial: true,
                ..Self::default()
            };
        };
        for (i, entry) in entries.enumerate() {
            if i >= 4096 || found.processes.len() >= 64 || Instant::now() > deadline {
                found.truncated = true;
                break;
            }
            let Ok(entry) = entry else {
                found.inaccessible += 1;
                continue;
            };
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let path = entry.path();
            let executable = fs::read_link(path.join("exe")).ok();
            let (name, method) = if let Some(exe) = &executable {
                (
                    exe.file_name().and_then(|s| s.to_str()).and_then(known),
                    "executable_name",
                )
            } else {
                found.inaccessible += 1;
                (
                    text(&path.join("comm"), 128).and_then(|s| known(s.trim())),
                    "process_name",
                )
            };
            let Some(service) = name else { continue };
            let mut listeners = BTreeSet::new();
            match fs::read_dir(path.join("fd")) {
                Ok(fds) => {
                    for (pos, fd) in fds.enumerate() {
                        if pos >= 512 || listeners.len() >= 16 || Instant::now() > deadline {
                            found.truncated = true;
                            break;
                        }
                        let Some(link) = fd.ok().and_then(|item| fs::read_link(item.path()).ok())
                        else {
                            found.partial = true;
                            continue;
                        };
                        let Some(inode) = link
                            .to_str()
                            .and_then(|s| s.strip_prefix("socket:["))
                            .and_then(|s| s.strip_suffix(']'))
                            .and_then(|s| s.parse::<u64>().ok())
                        else {
                            continue;
                        };
                        if let Some(addr) = sockets.get(&inode) {
                            listeners.insert(*addr);
                        }
                    }
                }
                Err(_) => found.inaccessible += 1,
            }
            let libraries = text(&path.join("maps"), 512 * 1024).map(|maps| {
                maps.lines()
                    .filter_map(|line| {
                        let basename = line.rsplit('/').next()?;
                        [
                            "libcrypto",
                            "libssl",
                            "libgnutls",
                            "libnss3",
                            "liboqs",
                            "libmbedtls",
                        ]
                        .into_iter()
                        .find(|name| basename.starts_with(&format!("{name}.so")))
                    })
                    .collect()
            });
            found.partial |= libraries.is_none();
            found.processes.push(Service {
                service,
                pid,
                method,
                listeners,
                libraries,
            });
        }
        found.partial |= found.truncated || found.inaccessible > 0;
        found.processes.sort_by_key(|s| (s.service, s.pid));
        found
    }

    pub fn owners(&self, address: SocketAddr) -> Vec<u32> {
        self.processes
            .iter()
            .filter(|p| {
                p.listeners.iter().any(|a| {
                    *a == address
                        || (a.ip().is_unspecified()
                            && a.is_ipv4() == address.is_ipv4()
                            && a.port() == address.port())
                })
            })
            .map(|p| p.pid)
            .collect()
    }
}

/// Fail closed when the managed process cannot be linked to the loopback port.
pub fn owns_loopback(pid: u32, port: u16) -> bool {
    if pid == 0 || port == 0 {
        return false;
    }
    let Some(table) = text(Path::new("/proc/net/tcp"), 1024 * 1024) else {
        return false;
    };
    let sockets: BTreeSet<_> = table
        .lines()
        .filter_map(socket)
        .filter(|(_, addr)| {
            addr.port() == port
                && (addr.ip().is_unspecified() || addr.ip() == std::net::Ipv4Addr::LOCALHOST)
        })
        .map(|(inode, _)| format!("socket:[{inode}]"))
        .collect();
    if sockets.len() != 1 {
        return false;
    }
    let Ok(mut fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };
    fds.by_ref()
        .take(4096)
        .flatten()
        .filter_map(|fd| fs::read_link(fd.path()).ok())
        .any(|path| sockets.contains(path.to_string_lossy().as_ref()))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn passive_socket_and_library_attribution() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        fs::create_dir_all(root.join("net")).unwrap();
        fs::create_dir_all(root.join("17/fd")).unwrap();
        fs::write(root.join("net/tcp"),"header\n0: 00000000:01BB 00000000:0000 0A 0 0 0 0 0 937\n1: 00000000:01BC 00000000:0000 01 0 0 0 0 0 938").unwrap();
        fs::write(
            root.join("17/maps"),
            "000 /lib/libssl.so.3\n001 /secret/private.pem",
        )
        .unwrap();
        std::os::unix::fs::symlink("/usr/sbin/nginx", root.join("17/exe")).unwrap();
        for (i, inode) in [937, 938].iter().enumerate() {
            std::os::unix::fs::symlink(
                format!("socket:[{inode}]"),
                root.join(format!("17/fd/{i}")),
            )
            .unwrap();
        }
        let services = Services::scan(root);
        assert!(services.partial); // IPv6 table unavailable
        assert_eq!(services.owners("127.0.0.1:443".parse().unwrap()), [17]);
        assert!(services.owners("127.0.0.1:444".parse().unwrap()).is_empty());
        let json = serde_json::to_string(&services).unwrap();
        assert!(json.contains("libssl") && json.contains("nginx") && !json.contains("secret"));
    }
}

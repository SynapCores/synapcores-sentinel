#![forbid(unsafe_code)]
//! Local environment discovery and explicitly approved, typed host hardening.
//! Discovery never changes host settings. No remote target is scanned.
use anyhow::{bail, ensure, Context, Result};
use ipnet::IpNet;
use sentinel_core::{unix_ms, ParserKind, SensorConfig, SensorKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    path::{Component, Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::io::AsyncReadExt;

const MAX_FILE: u64 = 128 * 1024;
const MAX_MANIFEST: u64 = 2 * 1024 * 1024;
const MAX_COMMAND: usize = 64 * 1024;
const SYSCTL_PATH: &str = "/etc/sysctl.d/60-sentineld.conf";
const SSH_PATH: &str = "/etc/ssh/sshd_config.d/00-sentineld.conf";
const SSH_MAIN: &str = "/etc/ssh/sshd_config";
const SYSCTL_CONTENT:&str="# Reviewed sentineld host hardening\nnet.ipv4.conf.all.accept_redirects = 0\nnet.ipv4.conf.default.accept_redirects = 0\nnet.ipv4.conf.all.send_redirects = 0\nnet.ipv4.conf.default.send_redirects = 0\nnet.ipv4.tcp_syncookies = 1\n";
const SSH_CONTENT:&str="# Reviewed sentineld SSH hardening; operator confirmed key access\nPermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nMaxAuthTries 3\n";
const SYSCTL_KEYS: [(&str, &str); 5] = [
    ("net.ipv4.conf.all.accept_redirects", "0"),
    ("net.ipv4.conf.default.accept_redirects", "0"),
    ("net.ipv4.conf.all.send_redirects", "0"),
    ("net.ipv4.conf.default.send_redirects", "0"),
    ("net.ipv4.tcp_syncookies", "1"),
];

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub root: PathBuf,
    pub state_dir: PathBuf,
    pub collect_live: bool,
    pub operator_user: Option<String>,
}
impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            state_dir: PathBuf::from("./state"),
            collect_live: true,
            operator_user: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub evidence: String,
    pub recommendation: String,
    pub automatic_fix_available: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub exposure: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorKey {
    pub user: String,
    pub authorized_keys_path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentReport {
    pub schema_version: u32,
    pub generated_ms: u64,
    pub fingerprint: String,
    pub host_identity: String,
    pub os: String,
    pub distribution: String,
    pub kernel: String,
    pub architecture: String,
    pub container: bool,
    pub effective_uid: Option<u32>,
    pub services: Vec<String>,
    pub listeners: Vec<Listener>,
    pub capabilities: BTreeMap<String, bool>,
    pub check_status: BTreeMap<String, String>,
    pub findings: Vec<Finding>,
    pub suggested_sensors: Vec<SensorConfig>,
    pub management_allowlist: Vec<IpNet>,
    pub ssh_effective: BTreeMap<String, String>,
    pub sysctl: BTreeMap<String, String>,
    pub file_snapshots: BTreeMap<String, FileSnapshot>,
    pub operator_key: Option<OperatorKey>,
    pub ssh_dropin_supported: bool,
    pub ssh_configuration_fingerprint: Option<String>,
    pub ssh_service_fingerprint: Option<String>,
    pub ssh_service_unit: Option<String>,
    pub scope: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileSnapshot {
    pub exists: bool,
    pub sha256: Option<String>,
    pub mode: Option<u32>,
    pub owner_uid: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Sysctl,
    SshKeyOnly,
    SshConfigPermissions,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedChange {
    pub kind: ChangeKind,
    pub path: String,
    pub before: FileSnapshot,
    pub after_content: Option<String>,
    pub after_mode: u32,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockdownPlan {
    pub schema_version: u32,
    pub id: String,
    pub created_ms: u64,
    pub environment_fingerprint: String,
    pub host_identity: String,
    pub os: String,
    pub changes: Vec<PlannedChange>,
    pub operator_key: Option<OperatorKey>,
    pub requires_operator_key_confirmation: bool,
    pub previous_sysctl: BTreeMap<String, String>,
    pub ssh_configuration_fingerprint: Option<String>,
    pub ssh_service_fingerprint: Option<String>,
    pub ssh_service_unit: Option<String>,
    pub manual_review: Vec<String>,
    pub status: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FirstRun {
    pub report: EnvironmentReport,
    pub plan: LockdownPlan,
    pub is_first_run: bool,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct ApplyOptions {
    pub root: PathBuf,
    pub backup_dir: PathBuf,
    pub activate: bool,
    pub operator_key_confirmed: bool,
}
impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/"),
            backup_dir: PathBuf::from("./state/lockdown-backups"),
            activate: true,
            operator_key_confirmed: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApplyResult {
    pub plan_id: String,
    pub applied: bool,
    pub changed_files: Vec<String>,
    pub backup_manifest: PathBuf,
    pub runtime_activated: bool,
}

fn bounded(s: &str, n: usize) -> String {
    let mut out = String::new();
    for c in s.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > n {
            break;
        }
        out.push(c);
    }
    out
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn host_identity(root: &Path) -> String {
    let value = text(root, "/etc/machine-id")
        .or_else(|| text(root, "/etc/hostname"))
        .unwrap_or_else(|| {
            root.canonicalize()
                .unwrap_or_else(|_| root.to_path_buf())
                .to_string_lossy()
                .into_owned()
        });
    digest(value.as_bytes())
}
fn sysctl_path(key: &str) -> String {
    format!(
        "/proc/sys/{}",
        if key.starts_with("net/") {
            key.to_owned()
        } else {
            key.replace('.', "/")
        }
    )
}
fn allowed_sysctl(key: &str) -> bool {
    if SYSCTL_KEYS.iter().any(|(k, _)| *k == key) {
        return true;
    }
    let parts: Vec<_> = key.split('/').collect();
    parts.len() == 5
        && parts[..3] == ["net", "ipv4", "conf"]
        && parts[3] != "."
        && parts[3] != ".."
        && !parts[3].is_empty()
        && parts[3].len() <= 32
        && parts[3]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.:-".contains(c))
        && matches!(parts[4], "accept_redirects" | "send_redirects")
}
fn sysctl_content(values: &BTreeMap<String, String>) -> Result<String> {
    ensure!(values.len() <= 512, "too many sysctl controls");
    let mut body = SYSCTL_CONTENT.to_owned();
    for (key, value) in values {
        ensure!(
            allowed_sysctl(key) && matches!(value.as_str(), "0" | "1"),
            "unapproved sysctl control"
        );
        if !SYSCTL_KEYS.iter().any(|(k, _)| *k == key) {
            body.push_str(&format!("{key} = 0\n"));
        }
    }
    Ok(body)
}
fn desired_sysctl(key: &str) -> &'static str {
    if key == "net.ipv4.tcp_syncookies" {
        "1"
    } else {
        "0"
    }
}
fn joined(root: &Path, path: &str) -> Result<PathBuf> {
    ensure!(
        root.is_absolute() && !root.components().any(|c| matches!(c, Component::ParentDir)),
        "root must be absolute without parent traversal"
    );
    ensure!(
        Path::new(path).is_absolute(),
        "target path must be absolute"
    );
    ensure!(
        Path::new(path)
            .components()
            .all(|c| !matches!(c, Component::ParentDir)),
        "parent traversal refused"
    );
    Ok(root.join(path.trim_start_matches('/')))
}
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    read_limit(path, MAX_FILE)
}
fn read_limit(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        !metadata.file_type().is_symlink() && metadata.is_file() && metadata.len() <= limit,
        "not a bounded regular file"
    );
    let mut out = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut out)?;
    ensure!(out.len() as u64 <= limit, "file grew beyond bound");
    Ok(out)
}
fn text(root: &Path, path: &str) -> Option<String> {
    // Follow read-only system links (os-release is commonly a link), while
    // preventing fixture roots from resolving into the real host filesystem.
    let path = joined(root, path).ok()?.canonicalize().ok()?;
    if !path.starts_with(root.canonicalize().ok()?) {
        return None;
    }
    read_bounded(&path)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}
fn snapshot(root: &Path, path: &str) -> Result<FileSnapshot> {
    let path = joined(root, path)?;
    match fs::symlink_metadata(&path) {
        Ok(m) => {
            ensure!(
                !m.file_type().is_symlink() && m.is_file(),
                "refusing non-regular target"
            );
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            Ok(FileSnapshot {
                exists: true,
                sha256: Some(digest(&read_bounded(&path)?)),
                mode: Some(m.permissions().mode() & 0o777),
                owner_uid: Some(m.uid()),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileSnapshot {
            exists: false,
            sha256: None,
            mode: None,
            owner_uid: None,
        }),
        Err(e) => Err(e.into()),
    }
}

fn executable(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|p| p.is_file())
}

async fn command(path: &Path, args: &[&str]) -> Result<String> {
    let mut child = tokio::process::Command::new(path)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut output = child.stdout.take().context("command output")?;
    let mut bytes = Vec::new();
    let run = async {
        (&mut output)
            .take((MAX_COMMAND + 1) as u64)
            .read_to_end(&mut bytes)
            .await?;
        ensure!(
            bytes.len() <= MAX_COMMAND,
            "discovery output exceeded bound"
        );
        let status = child.wait().await?;
        ensure!(
            status.success(),
            "discovery command unavailable or permission denied"
        );
        Ok::<_, anyhow::Error>(String::from_utf8_lossy(&bytes).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(3), run)
        .await
        .context("discovery command deadline")?
}

fn finding(
    report: &mut EnvironmentReport,
    id: &str,
    severity: &str,
    title: &str,
    evidence: impl AsRef<str>,
    recommendation: &str,
    fix: bool,
) {
    if report.findings.len() < 128 {
        report.findings.push(Finding {
            id: id.into(),
            severity: severity.into(),
            title: title.into(),
            evidence: bounded(evidence.as_ref(), 500),
            recommendation: recommendation.into(),
            automatic_fix_available: fix,
        });
    }
}

pub async fn scan(options: &ScanOptions) -> Result<EnvironmentReport> {
    ensure!(options.root.is_absolute(), "scan root must be absolute");
    ensure!(
        !options.collect_live || options.root == Path::new("/"),
        "live commands require the real root"
    );
    let os_release = text(&options.root, "/etc/os-release").unwrap_or_default();
    let release: BTreeMap<_, _> = os_release
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k, v.trim_matches('"')))
        .collect();
    let os: String = if release.contains_key("ID") {
        "linux".into()
    } else if options.collect_live {
        std::env::consts::OS.into()
    } else if joined(
        &options.root,
        "/System/Library/CoreServices/SystemVersion.plist",
    )?
    .exists()
    {
        "macos".into()
    } else {
        "unknown".into()
    };
    let mut report=EnvironmentReport{schema_version:1,generated_ms:unix_ms(),fingerprint:String::new(),host_identity:host_identity(&options.root),distribution:release.get("PRETTY_NAME").or_else(||release.get("ID")).map_or_else(||os.clone(),|v|bounded(v,128)),kernel:text(&options.root,"/proc/sys/kernel/osrelease").map(|v|bounded(v.trim(),128)).unwrap_or_default(),architecture:if options.collect_live{std::env::consts::ARCH.into()}else{"fixture".into()},container:joined(&options.root,"/.dockerenv")?.exists()||text(&options.root,"/proc/1/cgroup").is_some_and(|s|s.contains("docker")||s.contains("kubepods")||s.contains("containerd")),effective_uid:None,os,services:vec![],listeners:vec![],capabilities:BTreeMap::new(),check_status:BTreeMap::new(),findings:vec![],suggested_sensors:vec![],management_allowlist:vec![],ssh_effective:BTreeMap::new(),sysctl:BTreeMap::new(),file_snapshots:BTreeMap::new(),operator_key:None,ssh_dropin_supported:false,ssh_configuration_fingerprint:None,ssh_service_fingerprint:None,ssh_service_unit:None,scope:"Local read-only configuration and exposure checks, not a complete vulnerability or CVE assessment. Unavailable checks remain unknown. No remote host or network was scanned.".into()};
    for path in [SYSCTL_PATH, SSH_PATH, SSH_MAIN] {
        match snapshot(&options.root, path) {
            Ok(s) => {
                report.file_snapshots.insert(path.into(), s);
            }
            Err(_) => {
                report.check_status.insert(
                    path.into(),
                    "unavailable: non-regular file or permission denied".into(),
                );
            }
        }
    }
    let ssh = text(&options.root, SSH_MAIN).unwrap_or_default();
    let directives = ssh_directives(&ssh);
    report.ssh_dropin_supported = directives.iter().any(|(k, v)| {
        k == "include"
            && v.split_whitespace()
                .any(|p| p == "/etc/ssh/sshd_config.d/*.conf")
    }) && !directives.iter().any(|(k, _)| k == "match");
    if report.ssh_dropin_supported {
        let dir = joined(&options.root, "/etc/ssh/sshd_config.d")?;
        if let Ok(entries) = fs::read_dir(dir) {
            let mut count = 0;
            for entry in entries.flatten() {
                count += 1;
                if count > 64 {
                    report.ssh_dropin_supported = false;
                    break;
                }
                if entry.path().extension().and_then(|v| v.to_str()) == Some("conf") {
                    match read_bounded(&entry.path()) {
                        Ok(bytes) => {
                            if ssh_directives(&String::from_utf8_lossy(&bytes))
                                .iter()
                                .any(|(k, _)| k == "match")
                            {
                                report.ssh_dropin_supported = false;
                            }
                        }
                        Err(_) => report.ssh_dropin_supported = false,
                    }
                }
            }
        }
    }
    report.ssh_configuration_fingerprint = ssh_tree_fingerprint(&options.root).ok();
    report.ssh_dropin_supported &= report.ssh_configuration_fingerprint.is_some()
        && directives
            .iter()
            .filter(|(key, _)| key == "include")
            .all(|(_, value)| value == "/etc/ssh/sshd_config.d/*.conf");
    for key in ["services", "listeners", "firewall"] {
        report
            .check_status
            .insert(key.into(), "unknown: not inspected or unavailable".into());
    }
    // Parsed settings are tentative until sshd -T confirms effective values.
    for (k, v) in &directives {
        if matches!(
            k.as_str(),
            "passwordauthentication"
                | "permitrootlogin"
                | "pubkeyauthentication"
                | "kbdinteractiveauthentication"
        ) {
            report
                .ssh_effective
                .entry(k.clone())
                .or_insert(bounded(v, 64));
        }
    }
    report.check_status.insert(
        "ssh_effective".into(),
        if ssh.is_empty() {
            "unavailable"
        } else {
            "configuration hints; effective Include/Match settings not verified"
        }
        .into(),
    );
    for (key, _) in SYSCTL_KEYS {
        let path = format!("/proc/sys/{}", key.replace('.', "/"));
        if let Some(value) = text(&options.root, &path) {
            let value = value.trim();
            if matches!(value, "0" | "1") {
                report.sysctl.insert(key.into(), value.into());
            }
        }
    }
    // Linux combines all/interface redirect settings. Include every observed
    // interface, using slash notation so VLAN names containing dots stay intact.
    if let Ok(entries) = fs::read_dir(joined(&options.root, "/proc/sys/net/ipv4/conf")?) {
        for (index, entry) in entries.enumerate() {
            if index >= 64 {
                report.check_status.insert(
                    "interface_sysctl".into(),
                    "partial: interface limit reached".into(),
                );
                break;
            }
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if matches!(name.as_str(), "all" | "default") {
                continue;
            }
            for field in ["accept_redirects", "send_redirects"] {
                let key = format!("net/ipv4/conf/{name}/{field}");
                if allowed_sysctl(&key) {
                    if let Some(value) = text(&options.root, &sysctl_path(&key)) {
                        if matches!(value.trim(), "0" | "1") {
                            report.sysctl.insert(key, value.trim().into());
                        }
                    }
                }
            }
        }
    }
    if options.collect_live {
        collect_live(&mut report).await;
        let units: Vec<_> = report
            .services
            .iter()
            .filter(|unit| matches!(unit.as_str(), "ssh.service" | "sshd.service"))
            .cloned()
            .collect();
        if units.len() == 1 {
            match ssh_service_proof(&options.root, &units[0]).await {
                Ok(proof) => {
                    report.ssh_service_fingerprint = Some(proof);
                    report.ssh_service_unit = Some(units[0].clone());
                    report.check_status.insert("ssh_active_config".into(),"qualified standard active service using default SSH config; no custom options or drop-ins".into());
                }
                Err(_) => {
                    report.check_status.insert(
                        "ssh_active_config".into(),
                        "unknown/custom service launch: SSH authentication autofix withheld".into(),
                    );
                    finding(&mut report,"ssh_service_config_unknown","medium","Running SSH configuration could not be qualified","The service launch, environment, process arguments or unit layout is custom or unreadable.","Review the active SSH service configuration manually; default-file checks do not establish the running authentication policy.",false);
                }
            }
        }
    }
    discover_sensors(&mut report, options).await?;
    discover_key(&mut report, options).await?;
    let is_linux = report.os == "linux";
    if !is_linux {
        finding(
            &mut report,
            "firewall_platform",
            "info",
            "Linux enforcement is unavailable on this platform",
            "Discovery and reporting work locally; nftables enforcement requires Linux.",
            "Use a Linux deployment for kernel enforcement.",
            false,
        );
    }
    if report.effective_uid == Some(0) {
        finding(&mut report,"daemon_root","medium","Discovery is running as root","The scanner can inspect privileged settings; the long-running detector should use its dedicated unprivileged account.","Install the separate daemon and enforcer service accounts.",false);
    }
    for (key, weak, title) in [
        (
            "passwordauthentication",
            "yes",
            "SSH password authentication is enabled",
        ),
        (
            "kbdinteractiveauthentication",
            "yes",
            "SSH interactive authentication is enabled",
        ),
        ("permitrootlogin", "yes", "Direct SSH root login is enabled"),
    ] {
        if report.ssh_effective.get(key).is_some_and(|v| v == weak) {
            let ev = format!(
                "{} = {}; {}",
                key,
                weak,
                report
                    .check_status
                    .get("ssh_effective")
                    .cloned()
                    .unwrap_or_default()
            );
            let can_fix = report.os == "linux"
                && report.ssh_dropin_supported
                && report.operator_key.is_some()
                && report.ssh_service_fingerprint.is_some()
                && report.file_snapshots.contains_key(SSH_MAIN)
                && report.file_snapshots.contains_key(SSH_PATH)
                && (!options.collect_live
                    || report
                        .file_snapshots
                        .get(SSH_MAIN)
                        .and_then(|s| s.owner_uid)
                        == Some(0))
                && report
                    .check_status
                    .get("ssh_effective")
                    .is_some_and(|s| s == "verified with sshd -T");
            finding(&mut report,key,"high",title,ev,"Confirm a tested non-root operator key and review the generated SSH lockdown plan.",can_fix);
        }
    }
    if report
        .file_snapshots
        .get(SSH_MAIN)
        .and_then(|s| s.mode)
        .is_some_and(|m| m & 0o022 != 0)
    {
        let fixable = is_linux
            && (!options.collect_live
                || report
                    .file_snapshots
                    .get(SSH_MAIN)
                    .and_then(|s| s.owner_uid)
                    == Some(0));
        finding(
            &mut report,
            "ssh_config_writable",
            "high",
            "SSH configuration is writable by a group or others",
            "sshd_config permissions allow modification beyond its owner.",
            "Restrict the existing file to mode 0600 after reviewing ownership.",
            fixable,
        );
    }
    if options.collect_live
        && is_linux
        && report
            .file_snapshots
            .get(SSH_MAIN)
            .and_then(|s| s.owner_uid)
            .is_some_and(|uid| uid != 0)
    {
        finding(
            &mut report,
            "ssh_config_owner",
            "high",
            "SSH configuration is not root-owned",
            "A non-root account owns the main SSH configuration.",
            "Review its content and restore trusted ownership before applying SSH hardening.",
            false,
        );
    }
    let weak_sysctl: Vec<_> = report
        .sysctl
        .iter()
        .filter(|(key, value)| value.as_str() != desired_sysctl(key))
        .map(|(key, _)| key.clone())
        .collect();
    if !weak_sysctl.is_empty() {
        let all_known = SYSCTL_KEYS
            .iter()
            .all(|(key, _)| report.sysctl.contains_key(*key))
            && report.file_snapshots.contains_key(SYSCTL_PATH);
        finding(
            &mut report,
            "network_sysctl",
            "medium",
            "Network hardening settings can be tightened",
            weak_sysctl.join(", "),
            "Review redirect and SYN-cookie settings; routing and forwarding are not changed.",
            is_linux && all_known,
        );
    }
    let exposed: Vec<_> = report
        .listeners
        .iter()
        .filter(|l| {
            l.exposure == "non_loopback"
                && matches!(l.port, 21 | 23 | 3306 | 5432 | 6379 | 9200 | 27017)
        })
        .map(|l| format!("{}:{}", l.address, l.port))
        .collect();
    if !exposed.is_empty() {
        finding(&mut report,"exposed_services","high","Sensitive services listen beyond loopback",exposed.join(", "),"Review intended access and bind/firewall controls; the daemon will not close service ports automatically.",false);
    }
    if report.os == "linux" && report.capabilities.get("nft_rules_present") == Some(&false) {
        finding(&mut report,"firewall_unconfigured","medium","No nftables rules were observed","The nftables ruleset was readable and contained no rules. Other firewall mechanisms were not inferred.","Review firewall policy and management access before enabling enforcement.",false);
    }
    report.services.sort();
    report.services.dedup();
    report.management_allowlist.sort_by_key(ToString::to_string);
    report.management_allowlist.dedup();
    if serde_json::to_vec(&report)?.len() > 48 * 1024 {
        report.check_status.insert(
            "report_limits".into(),
            "partial: bounded report omitted additional listener/service/detail rows".into(),
        );
        while serde_json::to_vec(&report)?.len() > 48 * 1024 {
            if report.listeners.len() > 16 {
                report.listeners.pop();
            } else if report.services.len() > 16 {
                report.services.pop();
            } else if report.findings.len() > 16 {
                report.findings.pop();
            } else {
                bail!("environment report exceeds its bounded detail budget");
            }
        }
    }
    report.fingerprint = digest(&serde_json::to_vec(
        &json!({"os":report.os,"distribution":report.distribution,"kernel":report.kernel,"architecture":report.architecture,"container":report.container,"services":report.services,"ssh":report.ssh_effective,"sysctl":report.sysctl,"files":report.file_snapshots,"operator_key":report.operator_key,"host_identity":report.host_identity,"ssh_service":report.ssh_service_fingerprint}),
    )?);
    Ok(report)
}

fn ssh_directives(body: &str) -> Vec<(String, String)> {
    body.lines()
        .filter_map(|line| {
            let line = line.split('#').next()?.trim();
            let mut parts = line.splitn(2, char::is_whitespace);
            let key = parts.next()?;
            let value = parts.next()?.trim();
            Some((key.to_ascii_lowercase(), value.to_owned()))
        })
        .collect()
}

fn ssh_tree_fingerprint(root: &Path) -> Result<String> {
    let main = snapshot(root, SSH_MAIN)?;
    ensure!(main.exists, "SSH configuration absent");
    let mut files = BTreeMap::new();
    files.insert(SSH_MAIN.to_owned(), main);
    let dir = joined(root, "/etc/ssh/sshd_config.d")?;
    if let Ok(entries) = fs::read_dir(dir) {
        for (index, entry) in entries.enumerate() {
            ensure!(index < 64, "too many SSH drop-ins");
            let entry = entry?;
            if entry.path().extension().and_then(|v| v.to_str()) != Some("conf") {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF8 SSH drop-in"))?;
            let path = format!("/etc/ssh/sshd_config.d/{name}");
            let bytes = read_bounded(&entry.path())?;
            ensure!(
                !ssh_directives(&String::from_utf8_lossy(&bytes))
                    .iter()
                    .any(|(k, _)| matches!(k.as_str(), "match" | "include")),
                "conditional or nested SSH drop-in requires manual review"
            );
            files.insert(path.clone(), snapshot(root, &path)?);
        }
    }
    Ok(digest(&serde_json::to_vec(&files)?))
}

fn exec_arguments(value: &str) -> Result<Vec<String>> {
    let path = value
        .split_once("path=")
        .and_then(|(_, s)| s.split(';').next())
        .map(str::trim)
        .context("missing executable path")?;
    let argv = value
        .split_once("argv[]=")
        .and_then(|(_, s)| s.split(';').next())
        .context("missing executable arguments")?;
    let args: Vec<_> = argv.split_whitespace().map(str::to_owned).collect();
    ensure!(
        args.first().map(String::as_str) == Some(path),
        "wrapped SSH executable"
    );
    Ok(args)
}

fn qualified_ssh_launch(properties: &str, cmdline: &[u8], env_file: Option<&str>) -> Result<Value> {
    let mut fields: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in properties.lines() {
        if let Some((key, value)) = line.split_once('=') {
            fields.entry(key).or_default().push(value);
        }
    }
    let one = |key: &str| -> Result<&str> {
        let values = fields.get(key).context("missing SSH service property")?;
        ensure!(values.len() == 1, "ambiguous SSH service property");
        Ok(values[0])
    };
    ensure!(
        one("ActiveState")? == "active" && one("MainPID")?.parse::<u32>()? > 0,
        "SSH service is not active"
    );
    ensure!(
        one("Environment")?.is_empty() && one("DropInPaths")?.is_empty(),
        "SSH environment or unit drop-ins require manual review"
    );
    let env_path = one("EnvironmentFiles")?;
    ensure!(
        env_path.is_empty()
            || env_path == "/etc/default/ssh (ignore_errors=yes)"
            || env_path == "/etc/default/ssh (ignore_errors=no)",
        "custom SSH environment file"
    );
    for line in env_file.unwrap_or("").lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .context("custom SSH environment syntax")?;
        ensure!(
            key.trim() == "SSHD_OPTS" && matches!(value.trim(), "" | "\"\"" | "''"),
            "nonempty/custom SSHD_OPTS"
        );
    }
    let start = exec_arguments(one("ExecStart")?)?;
    ensure!(
        matches!(
            start.first().map(String::as_str),
            Some("/usr/sbin/sshd" | "/sbin/sshd")
        ),
        "custom SSH executable"
    );
    ensure!(
        start
            .iter()
            .skip(1)
            .all(|arg| matches!(arg.as_str(), "-D" | "-e" | "$SSHD_OPTS" | "${SSHD_OPTS}"))
            && start.iter().filter(|arg| arg.as_str() == "-D").count() == 1,
        "custom SSH command-line options"
    );
    let expected: Vec<_> = start
        .iter()
        .filter(|arg| !arg.starts_with('$'))
        .cloned()
        .collect();
    let proc = std::str::from_utf8(cmdline)?.trim_end_matches('\0');
    let actual: Vec<String> = if let Some(title) = proc.strip_prefix("sshd: ") {
        title
            .split_once(" [listener]")
            .context("unknown SSH process title")?
            .0
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    } else {
        proc.split('\0')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    };
    ensure!(
        actual == expected,
        "running SSH arguments differ from the default service"
    );
    let reloads = fields.get("ExecReload").context("SSH reload unavailable")?;
    ensure!(
        !reloads.is_empty() && reloads.len() <= 2,
        "custom SSH reload sequence"
    );
    let mut hup = 0;
    for reload in reloads {
        let args = exec_arguments(reload)?;
        let refs: Vec<_> = args.iter().map(String::as_str).collect();
        match refs.as_slice() {
            ["/bin/kill" | "/usr/bin/kill", "-HUP", "$MAINPID"] => hup += 1,
            ["/usr/sbin/sshd" | "/sbin/sshd", "-t"] => {}
            _ => bail!("custom SSH reload command"),
        }
    }
    ensure!(hup == 1, "standard SSH HUP reload not proven");
    Ok(
        json!({"active":true,"argv":expected,"unit":one("FragmentPath")?,"environment_file":env_path,"reload":"validated sshd test/HUP"}),
    )
}

async fn ssh_service_proof(root: &Path, unit: &str) -> Result<String> {
    Ok(ssh_service_identity(root, unit).await?.0)
}

async fn ssh_service_identity(root: &Path, unit: &str) -> Result<(String, u32)> {
    ensure!(
        root == Path::new("/") && matches!(unit, "ssh.service" | "sshd.service"),
        "unsupported SSH service qualification"
    );
    let systemctl =
        executable(&["/usr/bin/systemctl", "/bin/systemctl"]).context("systemctl unavailable")?;
    let properties=command(&systemctl,&["show",unit,"--no-pager","--property=MainPID,ExecStart,ExecReload,Environment,EnvironmentFiles,FragmentPath,DropInPaths,ActiveState"]).await?;
    let property = |key: &str| {
        properties
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .context("missing SSH launch property")
    };
    let pid: u32 = property("MainPID")?.parse()?;
    ensure!(pid > 0, "SSH service inactive");
    let env_setting = property("EnvironmentFiles")?;
    let env = if env_setting.is_empty() {
        None
    } else {
        ensure!(
            env_setting.starts_with("/etc/default/ssh "),
            "custom SSH environment file"
        );
        Some(text(root, "/etc/default/ssh").context("SSH environment file unreadable")?)
    };
    let fragment = property("FragmentPath")?;
    ensure!(
        matches!(
            fragment,
            "/usr/lib/systemd/system/ssh.service"
                | "/lib/systemd/system/ssh.service"
                | "/etc/systemd/system/ssh.service"
                | "/usr/lib/systemd/system/sshd.service"
                | "/lib/systemd/system/sshd.service"
                | "/etc/systemd/system/sshd.service"
        ),
        "nonstandard SSH unit location"
    );
    let metadata = fs::metadata(fragment)?;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    ensure!(
        metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0,
        "SSH unit is not root controlled"
    );
    no_symlink_ancestors(Path::new("/"), &Path::new(fragment).canonicalize()?)?;
    for namespace in ["mnt", "net"] {
        ensure!(
            fs::read_link(format!("/proc/{pid}/ns/{namespace}"))?
                == fs::read_link(format!("/proc/self/ns/{namespace}"))?,
            "SSH service belongs to a different host namespace"
        );
    }
    let cmdline = read_bounded(&PathBuf::from(format!("/proc/{pid}/cmdline")))?;
    let exe = fs::read_link(format!("/proc/{pid}/exe"))?;
    ensure!(
        executable(&["/usr/sbin/sshd", "/sbin/sshd"])
            .context("sshd unavailable")?
            .canonicalize()?
            == exe,
        "running SSH executable differs"
    );
    let launch = qualified_ssh_launch(&properties, &cmdline, env.as_deref())?;
    let environment_snapshot = if env.is_some() {
        let entry = snapshot(root, "/etc/default/ssh")?;
        ensure!(
            entry.owner_uid == Some(0) && entry.mode.is_some_and(|mode| mode & 0o022 == 0),
            "SSH environment file is not root controlled"
        );
        no_symlink_ancestors(Path::new("/"), &joined(root, "/etc/default/ssh")?)?;
        Some(entry)
    } else {
        None
    };
    Ok((
        digest(&serde_json::to_vec(
            &json!({"launch":launch,"unit_sha256":digest(&read_bounded(&Path::new(fragment).canonicalize()?)?),"environment":environment_snapshot}),
        )?),
        pid,
    ))
}

async fn collect_live(report: &mut EnvironmentReport) {
    if let Some(id) = executable(&["/usr/bin/id", "/bin/id"]) {
        if let Ok(out) = command(&id, &["-u"]).await {
            report.effective_uid = out.trim().parse().ok();
        }
    }
    if report.kernel.is_empty() {
        if let Some(uname) = executable(&["/usr/bin/uname", "/bin/uname"]) {
            if let Ok(out) = command(&uname, &["-r"]).await {
                report.kernel = bounded(out.trim(), 128);
            }
        }
    }
    if let Some(systemctl) = executable(&["/usr/bin/systemctl", "/bin/systemctl"]) {
        match command(
            &systemctl,
            &[
                "list-units",
                "--type=service",
                "--state=running",
                "--no-legend",
                "--plain",
                "--no-pager",
            ],
        )
        .await
        {
            Ok(out) => {
                report.services = out
                    .lines()
                    .take(128)
                    .filter_map(|line| line.split_whitespace().next())
                    .map(|s| bounded(s, 128))
                    .collect();
                report
                    .check_status
                    .insert("services".into(), "systemd active services".into());
            }
            Err(_) => {
                report.check_status.insert(
                    "services".into(),
                    "unavailable: not systemd or permission denied".into(),
                );
            }
        }
    }
    let sshd = executable(&["/usr/sbin/sshd", "/sbin/sshd"]);
    report.capabilities.insert("sshd".into(), sshd.is_some());
    if let Some(sshd) = sshd {
        if let Ok(out) = command(&sshd, &["-T"]).await {
            report.ssh_effective = ssh_directives(&out)
                .into_iter()
                .filter(|(k, _)| {
                    matches!(
                        k.as_str(),
                        "passwordauthentication"
                            | "permitrootlogin"
                            | "pubkeyauthentication"
                            | "kbdinteractiveauthentication"
                    )
                })
                .collect();
            report
                .check_status
                .insert("ssh_effective".into(), "verified with sshd -T".into());
        }
    }
    if let Some(ip) = executable(&["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]) {
        for args in [
            &["-j", "address", "show"][..],
            &["-j", "route", "show", "default"][..],
        ] {
            if let Ok(out) = command(&ip, args).await {
                if let Ok(value) = serde_json::from_str::<Value>(&out) {
                    for row in value.as_array().into_iter().flatten() {
                        if let Some(gateway) = row["gateway"]
                            .as_str()
                            .and_then(|s| s.parse::<IpAddr>().ok())
                        {
                            report.management_allowlist.push(host_net(gateway));
                        }
                        for address in row["addr_info"].as_array().into_iter().flatten() {
                            if let Some(ip) = address["local"]
                                .as_str()
                                .and_then(|s| s.parse::<IpAddr>().ok())
                            {
                                report.management_allowlist.push(host_net(ip));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Ok(connection) = std::env::var("SSH_CONNECTION") {
        if let Some(ip) = connection
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<IpAddr>().ok())
        {
            report.management_allowlist.push(host_net(ip));
        }
    }
    let nft = executable(&["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]);
    report.capabilities.insert("nft".into(), nft.is_some());
    if let Some(nft) = nft {
        match command(&nft, &["-j", "list", "ruleset"]).await {
            Ok(out) => {
                if let Ok(v) = serde_json::from_str::<Value>(&out) {
                    report.capabilities.insert(
                        "nft_rules_present".into(),
                        v["nftables"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|o| o.get("rule").is_some())),
                    );
                    report
                        .check_status
                        .insert("firewall".into(), "nftables ruleset inspected".into());
                }
            }
            Err(_) => {
                report.check_status.insert(
                    "firewall".into(),
                    "unknown: permission denied or nftables unavailable".into(),
                );
            }
        }
    }
    if let Some(ss) = executable(&["/usr/bin/ss", "/bin/ss"]) {
        if let Ok(out) = command(&ss, &["-H", "-lnt"]).await {
            report.listeners = parse_ss(&out);
            report
                .check_status
                .insert("listeners".into(), "local TCP socket table".into());
        }
    } else if let Some(lsof) = executable(&["/usr/sbin/lsof", "/usr/bin/lsof"]) {
        if let Ok(out) = command(&lsof, &["-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"]).await {
            report.listeners = parse_lsof(&out);
            report
                .check_status
                .insert("listeners".into(), "local TCP socket table".into());
        }
    }
    report.capabilities.insert(
        "journalctl".into(),
        executable(&["/usr/bin/journalctl", "/bin/journalctl"]).is_some(),
    );
    report.capabilities.insert(
        "synapcores_binary".into(),
        executable(&[
            "/usr/local/bin/synapcores",
            "/opt/homebrew/bin/synapcores",
            "/usr/bin/synapcores",
        ])
        .is_some(),
    );
}

fn host_net(ip: IpAddr) -> IpNet {
    IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }).expect("valid host prefix")
}
fn listener(value: &str) -> Option<Listener> {
    let (address, port) = value.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let address = address.trim_matches(['[', ']']);
    let exposure = if address.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) {
        "loopback"
    } else {
        "non_loopback"
    };
    Some(Listener {
        protocol: "tcp".into(),
        address: bounded(address, 128),
        port,
        exposure: exposure.into(),
    })
}
pub fn parse_ss(body: &str) -> Vec<Listener> {
    body.lines()
        .take(128)
        .filter_map(|line| line.split_whitespace().nth(3).and_then(listener))
        .collect()
}
pub fn parse_lsof(body: &str) -> Vec<Listener> {
    body.lines()
        .filter_map(|line| line.strip_prefix('n'))
        .take(128)
        .filter_map(listener)
        .collect()
}

async fn readable_log(path: &Path, live: bool) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        return false;
    }
    if !live {
        use std::os::unix::fs::PermissionsExt;
        return meta.permissions().mode() & 0o444 != 0;
    }
    // Access-check without opening: a replace-to-FIFO race must not strand the
    // first-run scan. The actual sensor independently opens nonblocking/nofollow.
    let Some(test) = executable(&["/usr/bin/test", "/bin/test"]) else {
        return false;
    };
    let Some(path) = path.to_str() else {
        return false;
    };
    command(&test, &["-r", path]).await.is_ok()
}

async fn discover_sensors(report: &mut EnvironmentReport, options: &ScanOptions) -> Result<()> {
    let running_ssh: Vec<_> = report
        .services
        .iter()
        .filter(|s| matches!(s.as_str(), "ssh.service" | "sshd.service"))
        .cloned()
        .collect();
    let mut journal_readable = false;
    if options.collect_live
        && !running_ssh.is_empty()
        && report.capabilities.get("journalctl") == Some(&true)
    {
        if let Some(journal) = executable(&["/usr/bin/journalctl", "/bin/journalctl"]) {
            journal_readable = command(
                &journal,
                &[
                    "--unit",
                    &running_ssh[0],
                    "--lines=1",
                    "--no-pager",
                    "--quiet",
                    "--output=short",
                ],
            )
            .await
            .is_ok();
        }
    }
    if journal_readable {
        report.suggested_sensors.push(SensorConfig {
            kind: SensorKind::Journald,
            parser: ParserKind::Ssh,
            units: running_ssh.clone(),
            from_start: false,
            path: None,
        });
    } else {
        for path in ["/var/log/auth.log", "/var/log/secure"] {
            let full = joined(&options.root, path)?;
            if readable_log(&full, options.collect_live).await {
                report.suggested_sensors.push(SensorConfig {
                    kind: SensorKind::FileTail,
                    path: Some(PathBuf::from(path)),
                    parser: ParserKind::Ssh,
                    units: vec![],
                    from_start: false,
                });
                break;
            }
        }
    }
    if !running_ssh.is_empty()
        && report
            .suggested_sensors
            .iter()
            .all(|sensor| !matches!(sensor.parser, ParserKind::Ssh))
    {
        finding(report,"ssh_sensor_access","medium","SSH is running but no readable authentication source was selected","The current daemon account could not read a supported SSH journal or regular authentication log.","Grant the dedicated service account appropriate journal/log access and rescan; this host's SSH activity is not monitored yet.",false);
    }
    let nginx = joined(&options.root, "/var/log/nginx/access.log")?;
    if readable_log(&nginx, options.collect_live).await {
        let config = text(&options.root, "/etc/nginx/nginx.conf").unwrap_or_default();
        if config.contains("real_ip_header") || config.contains("set_real_ip_from") {
            finding(report,"nginx_proxy_identity","medium","nginx rewrites client addresses","The main nginx configuration includes real-IP directives.","Configure a proxy/CDN enforcement adapter; automatic direct-peer log ingestion was not selected.",false);
        } else {
            report.suggested_sensors.push(SensorConfig {
                kind: SensorKind::FileTail,
                path: Some(PathBuf::from("/var/log/nginx/access.log")),
                parser: ParserKind::Nginx,
                units: vec![],
                from_start: false,
            });
            finding(report,"nginx_format_review","info","nginx access log detected","A readable standard nginx access log path exists. Included virtual-host configuration and CDN origin policy need operator review.","Keep dry-run until direct-peer combined format is confirmed.",false);
        }
    }
    Ok(())
}

fn operator_key(root: &Path, user: &str) -> Result<OperatorKey> {
    ensure!(
        !user.is_empty()
            && user.len() <= 64
            && user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c)),
        "invalid operator username"
    );
    let passwd = text(root, "/etc/passwd").context("operator account database unavailable")?;
    let account = passwd
        .lines()
        .find_map(|line| {
            let p: Vec<_> = line.split(':').collect();
            if p.len() < 7
                || p[0] != user
                || p[2] == "0"
                || matches!(p[6], "/usr/sbin/nologin" | "/sbin/nologin" | "/bin/false")
            {
                return None;
            }
            Some((p[2].parse::<u32>().ok()?, p[5].to_owned()))
        })
        .context("non-root login operator account not found")?;
    let path = format!("{}/.ssh/authorized_keys", account.1);
    let full = joined(root, &path)?;
    let home = joined(root, &account.1)?;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for checked in [&full, full.parent().context("SSH directory")?, &home] {
        let meta = fs::symlink_metadata(checked)?;
        ensure!(
            !meta.file_type().is_symlink()
                && (meta.uid() == account.0 || meta.uid() == 0)
                && meta.permissions().mode() & 0o022 == 0,
            "operator key paths must be owned by operator/root and not writable by other accounts"
        );
    }
    let keys = read_bounded(&full)?;
    let body = String::from_utf8_lossy(&keys);
    ensure!(
        body.lines().take(256).any(|line| {
            let p: Vec<_> = line.split_whitespace().collect();
            p.windows(2).any(|w| {
                matches!(
                    w[0],
                    "ssh-ed25519"
                        | "ssh-rsa"
                        | "ecdsa-sha2-nistp256"
                        | "sk-ssh-ed25519@openssh.com"
                ) && w[1].len() >= 16
                    && w[1]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
            })
        }),
        "no supported authorized public key found"
    );
    Ok(OperatorKey {
        user: user.into(),
        authorized_keys_path: path,
        sha256: digest(&keys),
    })
}
async fn discover_key(report: &mut EnvironmentReport, options: &ScanOptions) -> Result<()> {
    let Some(user) = &options.operator_user else {
        return Ok(());
    };
    if let Ok(key) = operator_key(&options.root, user) {
        if options.collect_live {
            let Some(keygen) = executable(&["/usr/bin/ssh-keygen", "/bin/ssh-keygen"]) else {
                return Ok(());
            };
            if command(&keygen, &["-l", "-f", &key.authorized_keys_path])
                .await
                .is_err()
            {
                return Ok(());
            }
        }
        report.operator_key = Some(key);
    } else {
        report.check_status.insert(
            "operator_key".into(),
            "no eligible non-root authorized key with safe ownership/permissions".into(),
        );
    }
    Ok(())
}

impl LockdownPlan {
    pub fn from_report(report: &EnvironmentReport) -> Result<Self> {
        let mut changes = Vec::new();
        let mut manual_review = Vec::new();
        let available = |id: &str| {
            report
                .findings
                .iter()
                .any(|f| f.id == id && f.automatic_fix_available)
        };
        if report.os == "linux" && available("network_sysctl") {
            changes.push(PlannedChange{kind:ChangeKind::Sysctl,path:SYSCTL_PATH.into(),before:report.file_snapshots.get(SYSCTL_PATH).context("missing sysctl snapshot")?.clone(),after_content:Some(sysctl_content(&report.sysctl)?),after_mode:0o600,reason:"Disable ICMP redirect acceptance/sending and enable SYN cookies; forwarding and routing are unchanged.".into()});
        }
        if report.os == "linux"
            && [
                "passwordauthentication",
                "permitrootlogin",
                "kbdinteractiveauthentication",
            ]
            .iter()
            .any(|id| available(id))
        {
            changes.push(PlannedChange{kind:ChangeKind::SshKeyOnly,path:SSH_PATH.into(),before:report.file_snapshots.get(SSH_PATH).context("missing SSH snapshot")?.clone(),after_content:Some(SSH_CONTENT.into()),after_mode:0o600,reason:"Require public-key SSH access and disable direct root/password login, after operator confirms tested key access.".into()});
        }
        if report.os == "linux" && available("ssh_config_writable") {
            changes.push(PlannedChange {
                kind: ChangeKind::SshConfigPermissions,
                path: SSH_MAIN.into(),
                before: report
                    .file_snapshots
                    .get(SSH_MAIN)
                    .context("missing SSH configuration snapshot")?
                    .clone(),
                after_content: None,
                after_mode: 0o600,
                reason: "Remove group/other write access to sshd_config.".into(),
            });
        }
        for finding in &report.findings {
            if !finding.automatic_fix_available && finding.severity != "info" {
                manual_review.push(format!("{}: {}", finding.title, finding.recommendation));
            }
        }
        let requires = changes.iter().any(|c| c.kind == ChangeKind::SshKeyOnly);
        let mut plan = Self {
            schema_version: 1,
            id: String::new(),
            created_ms: unix_ms(),
            environment_fingerprint: report.fingerprint.clone(),
            host_identity: report.host_identity.clone(),
            os: report.os.clone(),
            status: if changes.is_empty() {
                "review_only"
            } else {
                "pending_approval"
            }
            .into(),
            changes,
            operator_key: report.operator_key.clone(),
            requires_operator_key_confirmation: requires,
            previous_sysctl: report.sysctl.clone(),
            ssh_configuration_fingerprint: report.ssh_configuration_fingerprint.clone(),
            ssh_service_fingerprint: report.ssh_service_fingerprint.clone(),
            ssh_service_unit: report.ssh_service_unit.clone(),
            manual_review,
        };
        plan.id = plan.integrity_id()?;
        Ok(plan)
    }
    fn integrity_id(&self) -> Result<String> {
        let mut value = serde_json::to_value(self)?;
        value["id"] = json!("");
        Ok(digest(&serde_json::to_vec(&value)?))
    }
    pub fn summary(&self) -> String {
        let mut text = format!("Lockdown proposal {}\nStatus: {}\n", self.id, self.status);
        for change in &self.changes {
            text.push_str(&format!(
                "- {} -> mode {:04o}: {}\n",
                change.path, change.after_mode, change.reason
            ));
            if let Some(content) = &change.after_content {
                text.push_str(content);
            }
        }
        for advice in &self.manual_review {
            text.push_str(&format!("Manual review: {advice}\n"));
        }
        if self.requires_operator_key_confirmation {
            text.push_str(
                "Requires confirmation of a successfully tested non-root operator key.\n",
            );
        }
        text
    }
}

pub fn read_plan(path: &Path) -> Result<LockdownPlan> {
    let bytes = read_bounded(path)?;
    let plan: LockdownPlan = serde_json::from_slice(&bytes)?;
    ensure!(
        plan.id == plan.integrity_id()?,
        "lockdown plan integrity mismatch"
    );
    ensure!(
        plan.schema_version == 1 && plan.changes.len() <= 3,
        "unsupported plan structure"
    );
    Ok(plan)
}

pub async fn load_or_scan(options: &ScanOptions) -> Result<FirstRun> {
    let old = text_file_json::<EnvironmentReport>(&options.state_dir.join("environment.json")).ok();
    let report = scan(options).await?;
    let changed = old
        .as_ref()
        .is_some_and(|old| old.fingerprint != report.fingerprint);
    let plan = LockdownPlan::from_report(&report)?;
    private_json(&options.state_dir.join("environment.json"), &report)?;
    private_json(&options.state_dir.join("lockdown-plan.json"), &plan)?;
    Ok(FirstRun {
        is_first_run: old.is_none(),
        changed,
        report,
        plan,
    })
}

fn text_file_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_slice(&read_bounded(path)?)?)
}
fn private_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().context("state directory")?;
    use std::os::unix::fs::PermissionsExt;
    if !parent.exists() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let meta = fs::symlink_metadata(parent)?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink() && meta.permissions().mode() & 0o077 == 0,
        "state directory must be private and not a symlink"
    );
    write_atomic(path, &serde_json::to_vec_pretty(value)?, 0o600)
}
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path.parent().context("target parent")?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(
        ".sentineld-{}-{}.tmp",
        std::process::id(),
        unix_ms()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn validate_plan(plan: &LockdownPlan) -> Result<()> {
    ensure!(
        plan.schema_version == 1
            && plan.id.len() == 64
            && plan.id.chars().all(|c| c.is_ascii_hexdigit()),
        "unsupported plan"
    );
    ensure!(
        plan.os == "linux",
        "automatic host hardening is supported only on Linux"
    );
    ensure!(
        !plan.changes.is_empty() && plan.changes.len() <= 3,
        "plan has no applicable changes or exceeds action bound"
    );
    let mut kinds = std::collections::HashSet::new();
    for c in &plan.changes {
        ensure!(
            kinds.insert(format!("{:?}", c.kind)),
            "duplicate change kind"
        );
        match c.kind {
            ChangeKind::Sysctl => ensure!(
                c.path == SYSCTL_PATH
                    && c.after_content.as_deref()
                        == Some(sysctl_content(&plan.previous_sysctl)?.as_str())
                    && c.after_mode == 0o600,
                "unsupported sysctl change"
            ),
            ChangeKind::SshKeyOnly => ensure!(
                c.path == SSH_PATH
                    && c.after_content.as_deref() == Some(SSH_CONTENT)
                    && c.after_mode == 0o600
                    && plan.requires_operator_key_confirmation
                    && plan.operator_key.is_some()
                    && plan.ssh_service_fingerprint.is_some()
                    && matches!(
                        plan.ssh_service_unit.as_deref(),
                        Some("ssh.service" | "sshd.service")
                    ),
                "unsupported SSH change"
            ),
            ChangeKind::SshConfigPermissions => ensure!(
                c.path == SSH_MAIN
                    && c.after_content.is_none()
                    && c.after_mode == 0o600
                    && c.before.exists,
                "unsupported permission change"
            ),
        }
    }
    for (key, _) in SYSCTL_KEYS {
        if plan.changes.iter().any(|c| c.kind == ChangeKind::Sysctl) {
            ensure!(
                matches!(
                    plan.previous_sysctl.get(key).map(String::as_str),
                    Some("0" | "1")
                ),
                "missing reversible sysctl value"
            );
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct SavedFile {
    path: String,
    contents: Option<Vec<u8>>,
    mode: Option<u32>,
}
#[derive(Serialize, Deserialize)]
struct BackupManifest {
    plan: LockdownPlan,
    files: Vec<SavedFile>,
}

fn no_symlink_ancestors(root: &Path, target: &Path) -> Result<()> {
    let relative = target.strip_prefix(root).context("target escaped root")?;
    let mut current = root.to_path_buf();
    ensure!(
        !fs::symlink_metadata(root)?.file_type().is_symlink(),
        "root is a symlink"
    );
    for component in relative.components() {
        ensure!(
            matches!(component, Component::Normal(_)),
            "invalid target component"
        );
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                ensure!(
                    !meta.file_type().is_symlink(),
                    "symlink in lockdown target path"
                );
                if root == Path::new("/") {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    ensure!(meta.uid() == 0, "live lockdown paths must be root-owned");
                    if current != target {
                        ensure!(
                            meta.permissions().mode() & 0o022 == 0,
                            "live lockdown parent is writable by an unprivileged account"
                        );
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// A concrete plan and its exact ID must be approved. Fixture roots never run
/// host commands. For the real root, all changes are backed up before activation.
pub async fn apply_plan(
    plan: &LockdownPlan,
    options: &ApplyOptions,
    approved_plan_id: &str,
) -> Result<ApplyResult> {
    apply_plan_validated(plan, options, approved_plan_id, || Ok(())).await
}

async fn apply_plan_validated<F: Fn() -> Result<()>>(
    plan: &LockdownPlan,
    options: &ApplyOptions,
    approved_plan_id: &str,
    validate_after_write: F,
) -> Result<ApplyResult> {
    ensure!(
        plan.id == approved_plan_id,
        "explicit approval must match the exact plan ID"
    );
    ensure!(plan.id == plan.integrity_id()?, "plan changed since review");
    validate_plan(plan)?;
    ensure!(options.root.is_absolute(), "apply root must be absolute");
    let live = options.root == Path::new("/");
    ensure!(
        plan.host_identity == host_identity(&options.root),
        "plan belongs to a different host or fixture root"
    );
    ensure!(
        !options
            .root
            .components()
            .any(|c| matches!(c, Component::ParentDir)),
        "root traversal refused"
    );
    ensure!(
        live || options.root.canonicalize()? != Path::new("/"),
        "fixture root aliases the real root"
    );
    ensure!(
        !options.activate || live,
        "fixture roots cannot activate host commands"
    );
    ensure!(
        !live || options.activate,
        "real-root changes require validation and activation"
    );
    ensure!(
        !live || cfg!(target_os = "linux"),
        "host hardening requires Linux"
    );
    if plan.requires_operator_key_confirmation {
        ensure!(
            options.operator_key_confirmed,
            "confirm a successfully tested non-root operator key before disabling passwords"
        );
        let key = plan.operator_key.as_ref().context("missing operator key")?;
        ensure!(
            !key.user.is_empty() && key.user != "root",
            "root is not a recovery operator"
        );
        let current = operator_key(&options.root, &key.user)?;
        ensure!(
            current.authorized_keys_path == key.authorized_keys_path
                && current.sha256 == key.sha256,
            "operator authorized keys or ownership changed since review"
        );
    }
    if live {
        let id = executable(&["/usr/bin/id", "/bin/id"]).context("id unavailable")?;
        ensure!(
            command(&id, &["-u"]).await?.trim() == "0",
            "apply lockdown using a privileged operator command"
        );
    }
    if plan.changes.iter().any(|c| {
        matches!(
            c.kind,
            ChangeKind::SshKeyOnly | ChangeKind::SshConfigPermissions
        )
    }) {
        ensure!(
            plan.ssh_configuration_fingerprint.as_deref()
                == Some(&ssh_tree_fingerprint(&options.root)?),
            "SSH configuration changed since review; rescan and approve a fresh plan"
        );
    }
    if live && plan.requires_operator_key_confirmation {
        let unit = plan
            .ssh_service_unit
            .as_deref()
            .context("missing qualified SSH unit")?;
        ensure!(
            plan.ssh_service_fingerprint.as_deref()
                == Some(ssh_service_proof(&options.root, unit).await?.as_str()),
            "active SSH service options or unit changed since review; rescan before applying"
        );
    }
    if plan.changes.iter().any(|c| c.kind == ChangeKind::Sysctl) {
        for key in plan.previous_sysctl.keys() {
            let path = sysctl_path(key);
            ensure!(
                text(&options.root, &path).as_deref().map(str::trim)
                    == plan.previous_sysctl.get(key).map(String::as_str),
                "kernel settings changed since review; rescan and approve a fresh plan"
            );
        }
    }
    let mut files = Vec::new();
    for change in &plan.changes {
        let path = joined(&options.root, &change.path)?;
        no_symlink_ancestors(&options.root, &path)?;
        let current = snapshot(&options.root, &change.path)?;
        ensure!(
            current.exists == change.before.exists
                && current.sha256 == change.before.sha256
                && current.mode == change.before.mode
                && current.owner_uid == change.before.owner_uid,
            "{} changed since review; rescan and approve a fresh plan",
            change.path
        );
        let contents = if current.exists {
            Some(read_bounded(&path)?)
        } else {
            None
        };
        ensure!(
            contents.as_ref().map(|bytes| digest(bytes)) == change.before.sha256,
            "target changed while preparing its backup"
        );
        files.push(SavedFile {
            path: change.path.clone(),
            contents,
            mode: current.mode,
        });
    }
    let backup = options.backup_dir.join(format!("{}.json", plan.id));
    if live {
        ensure!(
            options.backup_dir.is_absolute(),
            "live backups require an absolute root-owned directory"
        );
        no_symlink_ancestors(Path::new("/"), &backup)?;
    }
    ensure!(
        !backup.exists(),
        "this plan already has a backup; rescan before another apply"
    );
    let manifest = BackupManifest {
        plan: plan.clone(),
        files,
    };
    private_json(&backup, &manifest)?;
    let operation: Result<()> = async {
        for (index, change) in plan.changes.iter().enumerate() {
            let path = joined(&options.root, &change.path)?;
            if let Some(content) = &change.after_content {
                write_atomic(&path, content.as_bytes(), change.after_mode)?;
            } else {
                // Replace the reviewed preimage atomically rather than chmod a
                // writable inode that an unprivileged process may still hold.
                write_atomic(
                    &path,
                    manifest.files[index]
                        .contents
                        .as_ref()
                        .context("missing permission-change preimage")?,
                    change.after_mode,
                )?;
            }
        }
        // The public caller always supplies the normal validator. Tests use
        // this private seam to exercise rollback after actual fixture writes.
        validate_after_write()?;
        if live {
            activate(plan).await?;
        }
        Ok(())
    }
    .await;
    if let Err(error) = operation {
        let recovery = restore(&manifest, options).await;
        return Err(anyhow::anyhow!(
            "lockdown validation/apply failed: {error}; rollback {}",
            if recovery.is_ok() {
                "completed"
            } else {
                "requires operator attention; original files remain in the backup manifest"
            }
        ));
    }
    let result = ApplyResult {
        plan_id: plan.id.clone(),
        applied: true,
        changed_files: plan.changes.iter().map(|c| c.path.clone()).collect(),
        backup_manifest: backup.clone(),
        runtime_activated: live,
    };
    if let Err(error) = private_json(&backup.with_extension("result.json"), &result) {
        let restored = restore(&manifest, options).await;
        bail!(
            "could not persist lockdown receipt: {error}; rollback {}",
            if restored.is_ok() {
                "completed"
            } else {
                "requires operator attention"
            }
        );
    }
    Ok(result)
}

async fn activate(plan: &LockdownPlan) -> Result<()> {
    if plan.changes.iter().any(|c| c.kind == ChangeKind::Sysctl) {
        let sysctl =
            executable(&["/usr/sbin/sysctl", "/sbin/sysctl"]).context("sysctl unavailable")?;
        command(&sysctl, &["-p", SYSCTL_PATH]).await?;
        for key in plan.previous_sysctl.keys() {
            ensure!(
                text(Path::new("/"), &sysctl_path(key))
                    .as_deref()
                    .map(str::trim)
                    == Some(desired_sysctl(key)),
                "effective kernel setting differs from approved plan"
            );
        }
    }
    if plan.changes.iter().any(|c| {
        matches!(
            c.kind,
            ChangeKind::SshKeyOnly | ChangeKind::SshConfigPermissions
        )
    }) {
        let sshd = executable(&["/usr/sbin/sshd", "/sbin/sshd"]).context("sshd unavailable")?;
        command(&sshd, &["-t", "-f", SSH_MAIN]).await?;
        if plan.requires_operator_key_confirmation {
            let user = &plan.operator_key.as_ref().context("operator key")?.user;
            let condition = format!("user={user},host=localhost,addr=127.0.0.1");
            let effective: BTreeMap<_, _> =
                ssh_directives(&command(&sshd, &["-T", "-C", &condition]).await?)
                    .into_iter()
                    .collect();
            for (key, want) in [
                ("passwordauthentication", "no"),
                ("permitrootlogin", "no"),
                ("kbdinteractiveauthentication", "no"),
                ("pubkeyauthentication", "yes"),
            ] {
                ensure!(
                    effective.get(key).map(String::as_str) == Some(want),
                    "effective SSH settings differ from the approved plan"
                );
            }
        }
        reload_for_plan(plan).await?;
        if plan.requires_operator_key_confirmation {
            let unit = plan
                .ssh_service_unit
                .as_deref()
                .context("qualified SSH unit")?;
            ensure!(
                plan.ssh_service_fingerprint.as_deref()
                    == Some(ssh_service_proof(Path::new("/"), unit).await?.as_str()),
                "active SSH launch differs after reload"
            );
        }
    }
    Ok(())
}

async fn reload_ssh() -> Result<()> {
    let systemctl = executable(&["/usr/bin/systemctl", "/bin/systemctl"])
        .context("systemctl unavailable; automatic SSH activation refused")?;
    for unit in ["ssh.service", "sshd.service"] {
        if command(&systemctl, &["reload", unit]).await.is_ok() {
            return Ok(());
        }
    }
    bail!("SSH service reload failed")
}

async fn reload_for_plan(plan: &LockdownPlan) -> Result<()> {
    if plan.requires_operator_key_confirmation {
        let unit = plan
            .ssh_service_unit
            .as_deref()
            .context("qualified SSH unit")?;
        ensure!(
            matches!(unit, "ssh.service" | "sshd.service"),
            "unsupported SSH service"
        );
        let systemctl = executable(&["/usr/bin/systemctl", "/bin/systemctl"])
            .context("systemctl unavailable")?;
        command(&systemctl, &["reload", unit]).await?;
        Ok(())
    } else {
        reload_ssh().await
    }
}

async fn restore(manifest: &BackupManifest, options: &ApplyOptions) -> Result<()> {
    let mut failed = 0u32;
    // Attempt every reversible item even if one target is unavailable. A
    // partially unavailable filesystem must not prevent other recovery work.
    for saved in manifest.files.iter().rev() {
        let attempt: Result<()> = (|| {
            let path = joined(&options.root, &saved.path)?;
            no_symlink_ancestors(&options.root, &path)?;
            if let Some(bytes) = &saved.contents {
                write_atomic(&path, bytes, saved.mode.unwrap_or(0o600))?;
            } else if path.exists() {
                fs::remove_file(&path)?;
                File::open(path.parent().context("rollback parent")?)?.sync_all()?;
            }
            Ok(())
        })();
        if attempt.is_err() {
            failed += 1;
        }
    }
    if options.root == Path::new("/") && options.activate {
        if manifest
            .plan
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::Sysctl)
        {
            if let Some(sysctl) = executable(&["/usr/sbin/sysctl", "/sbin/sysctl"]) {
                for (key, value) in &manifest.plan.previous_sysctl {
                    if command(&sysctl, &["-w", &format!("{key}={value}")])
                        .await
                        .is_err()
                    {
                        failed += 1;
                    }
                }
            } else {
                failed += 1;
            }
        }
        if manifest.plan.changes.iter().any(|c| {
            matches!(
                c.kind,
                ChangeKind::SshKeyOnly | ChangeKind::SshConfigPermissions
            )
        }) && reload_for_plan(&manifest.plan).await.is_err()
        {
            failed += 1;
        }
    }
    ensure!(failed==0,"{failed} rollback operations require operator attention; preserved backups contain original files");
    Ok(())
}

pub async fn rollback_plan(
    backup_manifest: &Path,
    options: &ApplyOptions,
    approved_plan_id: &str,
) -> Result<()> {
    ensure!(
        options.root != Path::new("/") || cfg!(target_os = "linux"),
        "live rollback requires Linux"
    );
    let manifest: BackupManifest =
        serde_json::from_slice(&read_limit(backup_manifest, MAX_MANIFEST)?)?;
    ensure!(
        manifest.plan.id == approved_plan_id && manifest.plan.id == manifest.plan.integrity_id()?,
        "rollback approval does not match backup plan"
    );
    validate_plan(&manifest.plan)?;
    ensure!(
        manifest.plan.host_identity == host_identity(&options.root),
        "rollback belongs to a different host"
    );
    ensure!(
        manifest.files.len() == manifest.plan.changes.len(),
        "invalid backup file count"
    );
    for (saved, change) in manifest.files.iter().zip(&manifest.plan.changes) {
        ensure!(
            saved.path == change.path
                && saved.contents.as_ref().map(|b| digest(b)) == change.before.sha256,
            "backup content does not match reviewed preimage"
        );
        ensure!(
            saved.mode == change.before.mode,
            "backup mode differs from the reviewed preimage"
        );
        let current = snapshot(&options.root, &change.path)?;
        let expected_hash = change
            .after_content
            .as_ref()
            .map(|s| digest(s.as_bytes()))
            .or_else(|| change.before.sha256.clone());
        ensure!(
            current.exists
                && current.sha256 == expected_hash
                && current.mode == Some(change.after_mode),
            "{} changed after lockdown; rollback would overwrite a newer operator change",
            change.path
        );
    }
    ensure!(
        options.root != Path::new("/") || options.activate,
        "real-root rollback requires activation"
    );
    ensure!(
        !options.activate || options.root == Path::new("/"),
        "fixture roots cannot activate commands"
    );
    restore(&manifest, options).await
}

/// Bind approval to the running, standard systemd SSH service and full config tree.
pub async fn ssh_remediation_preimage() -> Result<(String, u32)> {
    let root = Path::new("/");
    let mut proof = None;
    for unit in ["ssh.service", "sshd.service"] {
        if let Ok(value) = ssh_service_identity(root, unit).await {
            proof = Some(value);
            break;
        }
    }
    let (identity, pid) = proof.context("standard SSH service required")?;
    let fingerprint = ssh_tree_fingerprint(root)?;
    Ok((
        digest(format!("{identity}:{fingerprint}:{pid}").as_bytes()),
        pid,
    ))
}

pub async fn activate_ssh_config() -> Result<()> {
    let sshd = executable(&["/usr/sbin/sshd", "/sbin/sshd"]).context("missing sshd")?;
    command(&sshd, &["-t"]).await?;
    reload_ssh().await
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (tempfile::TempDir, ScanOptions) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir_all(root.join("etc/ssh/sshd_config.d")).unwrap();
        fs::write(
            root.join("etc/os-release"),
            "ID=ubuntu\nPRETTY_NAME=\"Ubuntu fixture\"\n",
        )
        .unwrap();
        fs::write(root.join("etc/ssh/sshd_config"),"Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\nPubkeyAuthentication yes\n").unwrap();
        for (key, _) in SYSCTL_KEYS {
            let path = root.join(format!("proc/sys/{}", key.replace('.', "/")));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "1\n").unwrap();
        }
        let options = ScanOptions {
            root,
            state_dir: temp.path().join("state"),
            collect_live: false,
            operator_user: None,
        };
        (temp, options)
    }
    #[tokio::test]
    async fn scan_is_read_only_and_first_run_state_is_private() {
        let (_temp, options) = fixture();
        let before = fs::read(options.root.join("etc/ssh/sshd_config")).unwrap();
        let first = load_or_scan(&options).await.unwrap();
        assert!(first.is_first_run);
        assert_eq!(first.report.os, "linux");
        assert!(first
            .report
            .findings
            .iter()
            .any(|f| f.id == "network_sysctl"));
        assert_eq!(
            fs::read(options.root.join("etc/ssh/sshd_config")).unwrap(),
            before
        );
        assert!(options.state_dir.join("lockdown-plan.json").is_file());
        let next = load_or_scan(&options).await.unwrap();
        assert!(!next.is_first_run);
        assert!(!next.changed);
    }
    #[tokio::test]
    async fn exact_approval_and_current_preimage_are_required() {
        let (_temp, options) = fixture();
        let report = scan(&options).await.unwrap();
        let plan = LockdownPlan::from_report(&report).unwrap();
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        assert!(apply_plan(&plan, &apply, "yes").await.is_err());
        fs::create_dir_all(options.root.join("etc/sysctl.d")).unwrap();
        fs::write(
            options.root.join(SYSCTL_PATH.trim_start_matches('/')),
            "new operator settings\n",
        )
        .unwrap();
        assert!(apply_plan(&plan, &apply, &plan.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("changed since review"));
    }
    #[tokio::test]
    async fn fixture_apply_and_rollback_restore_original() {
        let (_temp, options) = fixture();
        let report = scan(&options).await.unwrap();
        let plan = LockdownPlan::from_report(&report).unwrap();
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        let result = apply_plan(&plan, &apply, &plan.id).await.unwrap();
        assert!(result.applied);
        assert_eq!(text(&options.root, SYSCTL_PATH).unwrap(), SYSCTL_CONTENT);
        rollback_plan(&result.backup_manifest, &apply, &plan.id)
            .await
            .unwrap();
        assert!(!joined(&options.root, SYSCTL_PATH).unwrap().exists());
    }
    #[tokio::test]
    async fn arbitrary_plan_contents_and_symlinks_are_refused() {
        let (_temp, options) = fixture();
        let mut plan = LockdownPlan::from_report(&scan(&options).await.unwrap()).unwrap();
        plan.changes[0].after_content = Some("kernel.modprobe=/tmp/attacker".into());
        plan.id = plan.integrity_id().unwrap();
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        assert!(apply_plan(&plan, &apply, &plan.id).await.is_err());
        let plan = LockdownPlan::from_report(&scan(&options).await.unwrap()).unwrap();
        std::os::unix::fs::symlink("/tmp", options.root.join("etc/sysctl.d")).unwrap();
        assert!(apply_plan(&plan, &apply, &plan.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("symlink"));
    }
    #[test]
    fn listener_formats_classify_exposure_without_network_scan() {
        let parsed =
            parse_ss("LISTEN 0 128 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 128 [::]:6379 [::]:*\n");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].exposure, "loopback");
        assert_eq!(parsed[1].exposure, "non_loopback");
        let parsed = parse_lsof("p1\nn*:3306\nn[::1]:8080\n");
        assert_eq!(parsed[0].port, 3306);
        assert_eq!(parsed[1].exposure, "loopback");
    }
    #[tokio::test]
    async fn password_changes_need_effective_settings_and_nonroot_key_proof() {
        let (_temp, options) = fixture();
        let mut report = scan(&options).await.unwrap();
        assert!(LockdownPlan::from_report(&report)
            .unwrap()
            .changes
            .iter()
            .all(|c| c.kind != ChangeKind::SshKeyOnly));
        report.operator_key = Some(OperatorKey {
            user: "operator".into(),
            authorized_keys_path: "/home/operator/.ssh/authorized_keys".into(),
            sha256: digest(b"key"),
        });
        report.ssh_service_fingerprint = Some("fixture-proof".into());
        report.ssh_service_unit = Some("ssh.service".into());
        report
            .check_status
            .insert("ssh_effective".into(), "verified with sshd -T".into());
        for f in &mut report.findings {
            if f.id == "passwordauthentication" {
                f.automatic_fix_available = true;
            }
        }
        let plan = LockdownPlan::from_report(&report).unwrap();
        assert!(plan.requires_operator_key_confirmation);
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        assert!(apply_plan(&plan, &apply, &plan.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("tested non-root operator key"));
    }

    #[tokio::test]
    async fn interface_redirects_include_vlan_names_and_stale_kernel_values_refuse_apply() {
        let (_temp, options) = fixture();
        for name in ["accept_redirects", "send_redirects"] {
            let p = options
                .root
                .join(format!("proc/sys/net/ipv4/conf/eth0.100/{name}"));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "1\n").unwrap();
        }
        let plan = LockdownPlan::from_report(&scan(&options).await.unwrap()).unwrap();
        assert!(plan.changes[0]
            .after_content
            .as_ref()
            .unwrap()
            .contains("net/ipv4/conf/eth0.100/send_redirects = 0"));
        fs::write(
            options
                .root
                .join("proc/sys/net/ipv4/conf/eth0.100/send_redirects"),
            "0\n",
        )
        .unwrap();
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        assert!(apply_plan(&plan, &apply, &plan.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("kernel settings changed"));
    }

    #[tokio::test]
    async fn rollback_refuses_new_operator_changes_and_plan_cannot_move_hosts() {
        let (_temp, options) = fixture();
        let plan = LockdownPlan::from_report(&scan(&options).await.unwrap()).unwrap();
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        let (_other, other) = fixture();
        let wrong = ApplyOptions {
            root: other.root,
            ..apply.clone()
        };
        assert!(apply_plan(&plan, &wrong, &plan.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("different host"));
        let done = apply_plan(&plan, &apply, &plan.id).await.unwrap();
        fs::write(
            joined(&options.root, SYSCTL_PATH).unwrap(),
            "new operator policy\n",
        )
        .unwrap();
        assert!(rollback_plan(&done.backup_manifest, &apply, &plan.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("newer operator change"));
        assert_eq!(
            text(&options.root, SYSCTL_PATH).unwrap(),
            "new operator policy\n"
        );
    }

    #[tokio::test]
    async fn state_permissions_are_never_changed_on_existing_directories() {
        use std::os::unix::fs::PermissionsExt;
        let (_temp, options) = fixture();
        fs::create_dir(&options.state_dir).unwrap();
        fs::set_permissions(&options.state_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load_or_scan(&options).await.is_err());
        assert_eq!(
            fs::metadata(&options.state_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(!options.state_dir.join("environment.json").exists());
    }

    #[tokio::test]
    async fn os_release_links_are_read_only_and_fixture_links_cannot_escape() {
        let (_temp, options) = fixture();
        let release = options.root.join("etc/os-release");
        fs::remove_file(&release).unwrap();
        fs::create_dir_all(options.root.join("usr/lib")).unwrap();
        fs::write(
            options.root.join("usr/lib/os-release"),
            "ID=ubuntu\nPRETTY_NAME=linked-fixture\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../usr/lib/os-release", &release).unwrap();
        assert_eq!(scan(&options).await.unwrap().distribution, "linked-fixture");
        fs::remove_file(&release).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &release).unwrap();
        assert!(text(&options.root, "/etc/os-release").is_none());
    }

    #[tokio::test]
    async fn new_ssh_dropin_invalidates_the_reviewed_tree() {
        use std::os::unix::fs::PermissionsExt;
        let (_temp, options) = fixture();
        fs::set_permissions(
            options.root.join("etc/ssh/sshd_config"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        let plan = LockdownPlan::from_report(&scan(&options).await.unwrap()).unwrap();
        assert!(plan
            .changes
            .iter()
            .any(|c| c.kind == ChangeKind::SshConfigPermissions));
        fs::write(
            options.root.join("etc/ssh/sshd_config.d/new.conf"),
            "PermitRootLogin prohibit-password\n",
        )
        .unwrap();
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        assert!(apply_plan(&plan, &apply, &plan.id)
            .await
            .unwrap_err()
            .to_string()
            .contains("SSH configuration changed"));
    }

    #[tokio::test]
    async fn macos_profile_is_reviewable_but_never_applied() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let p = root.join("System/Library/CoreServices/SystemVersion.plist");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "fixture").unwrap();
        let options = ScanOptions {
            root: root.clone(),
            state_dir: temp.path().join("state"),
            collect_live: false,
            operator_user: None,
        };
        let first = load_or_scan(&options).await.unwrap();
        assert_eq!(first.report.os, "macos");
        assert_eq!(
            read_plan(&options.state_dir.join("lockdown-plan.json"))
                .unwrap()
                .status,
            "review_only"
        );
        let apply = ApplyOptions {
            root,
            backup_dir: temp.path().join("backup"),
            activate: false,
            operator_key_confirmed: false,
        };
        assert!(apply_plan(&first.plan, &apply, &first.plan.id)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn failed_validation_restores_every_file_and_mode() {
        use std::os::unix::fs::PermissionsExt;
        let (_temp, options) = fixture();
        let main = options.root.join("etc/ssh/sshd_config");
        fs::set_permissions(&main, fs::Permissions::from_mode(0o666)).unwrap();
        let before = fs::read(&main).unwrap();
        let plan = LockdownPlan::from_report(&scan(&options).await.unwrap()).unwrap();
        assert_eq!(plan.changes.len(), 2);
        let apply = ApplyOptions {
            root: options.root.clone(),
            backup_dir: options.state_dir.join("backups"),
            activate: false,
            operator_key_confirmed: false,
        };
        let result = apply_plan_validated(&plan, &apply, &plan.id, || {
            bail!("simulated validation failure")
        })
        .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("rollback completed"));
        assert_eq!(fs::read(&main).unwrap(), before);
        assert_eq!(
            fs::metadata(&main).unwrap().permissions().mode() & 0o777,
            0o666
        );
        assert!(!joined(&options.root, SYSCTL_PATH).unwrap().exists());
        assert!(apply.backup_dir.join(format!("{}.json", plan.id)).is_file());
    }

    const STANDARD_SSH_UNIT:&str="MainPID=649\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; pid=0 ; }\nEnvironment=\nEnvironmentFiles=/etc/default/ssh (ignore_errors=yes)\nActiveState=active\nFragmentPath=/usr/lib/systemd/system/ssh.service\nDropInPaths=\nExecReload={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -t ; ignore_errors=no ; }\nExecReload={ path=/bin/kill ; argv[]=/bin/kill -HUP $MAINPID ; ignore_errors=no ; }\n";

    #[test]
    fn standard_active_ssh_launch_is_qualified_without_custom_options() {
        let title = b"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\0";
        assert!(
            qualified_ssh_launch(STANDARD_SSH_UNIT, title, Some("# defaults\nSSHD_OPTS=\n"))
                .is_ok()
        );
        assert!(qualified_ssh_launch(
            STANDARD_SSH_UNIT,
            b"/usr/sbin/sshd\0-D\0",
            Some("SSHD_OPTS=\"\"\n")
        )
        .is_ok());
    }

    #[test]
    fn custom_ssh_configuration_options_environment_or_unit_require_manual_review() {
        let title = b"sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\0";
        for altered in [
            STANDARD_SSH_UNIT.replace("-D $SSHD_OPTS", "-D -f /custom/sshd_config"),
            STANDARD_SSH_UNIT.replace("Environment=\n", "Environment=SSHD_OPTS=-f /custom\n"),
            STANDARD_SSH_UNIT.replace(
                "DropInPaths=\n",
                "DropInPaths=/etc/systemd/system/ssh.service.d/custom.conf\n",
            ),
            STANDARD_SSH_UNIT.replace(
                "/etc/default/ssh (ignore_errors=yes)",
                "/etc/private/service-env (ignore_errors=yes)",
            ),
            STANDARD_SSH_UNIT.replace("/bin/kill -HUP $MAINPID", "/bin/kill -USR1 $MAINPID"),
        ] {
            assert!(qualified_ssh_launch(&altered, title, Some("SSHD_OPTS=\n")).is_err());
        }
        assert!(qualified_ssh_launch(
            STANDARD_SSH_UNIT,
            title,
            Some("SSHD_OPTS='-f /custom/sshd_config'\n")
        )
        .is_err());
        assert!(qualified_ssh_launch(
            STANDARD_SSH_UNIT,
            b"sshd: /usr/sbin/sshd -D -f /custom [listener] 0 of 10-100 startups\0",
            Some("SSHD_OPTS=\n")
        )
        .is_err());
    }
}

#![forbid(unsafe_code)]

//! Trusted local log sensors. Log JSON never supplies proof of a TCP handshake.
use anyhow::{bail, Context, Result};
use regex::Regex;
use sentinel_core::{
    inspect_http, BoundedStr, Event, EventKind, HttpMeta, ParserKind, SensorConfig, SensorKind,
    Service,
};
use std::{net::IpAddr, path::Path, process::Stdio, sync::OnceLock, time::Duration};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt},
    sync::mpsc,
};
use tokio_util::sync::CancellationToken;

pub const MAX_LINE_BYTES: usize = 8192;

fn ssh_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Both ends are anchored. An SSH username may itself contain spaces,
    // forged sshd prefixes, or "from ... port ... ssh2". The greedy username
    // capture and final trusted session suffix select the actual peer rather
    // than any attacker-supplied substring embedded inside that username.
    RE.get_or_init(|| Regex::new(r"^(?:(?:[A-Z][a-z]{2} +\d{1,2}(?: \d{2}:\d{2}:\d{2}(?:\.\d+)?)?|\d{4}-\d{2}-\d{2}T\S+) \S+ )?sshd(?:-session)?(?:\[\d+\])?: Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(.+) from (\S+) port (\d+) ssh2(?: \[preauth\])?$").expect("constant regex"))
}

fn nginx_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"^(\S+) \S+ \S+ \[[^\]]+\] "([A-Z]{1,16}) ([^ ]+) HTTP/[0-9.]+" ([0-9]{3}) (?:[0-9]+|-) "[^"]*" "([^"]*)"(?:\s|$)"#).expect("constant regex"))
}

fn safe_path(path: &str) -> BoundedStr<512> {
    BoundedStr::new(path.split(['?', '#']).next().unwrap_or("/"))
}

/// Parse at most 8 KiB. Original lines and request queries are never retained.
/// `Ssh`/`Nginx` require operator-controlled local logs recording the direct peer.
pub fn parse(parser: ParserKind, line: &str) -> Option<Event> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    match parser {
        ParserKind::Ssh => {
            let captures = ssh_regex().captures(line)?;
            let src: IpAddr = captures[2].parse().ok()?;
            captures[3].parse::<u16>().ok()?;
            let mut event = Event::new("sshd_log", Service::Ssh, EventKind::AuthFail, Some(src));
            event.user = Some(BoundedStr::new(&captures[1]));
            event.dst_port = Some(22);
            event.verified_src = true;
            event.raw = BoundedStr::new("sshd authentication failed; credentials omitted");
            Some(event)
        }
        ParserKind::Nginx => {
            let captures = nginx_regex().captures(line)?;
            let src = captures[1].parse().ok()?;
            let mut event = Event::new("nginx_log", Service::Http, EventKind::Request, Some(src));
            let status: u16 = captures[4].parse().ok()?;
            if !(100..=599).contains(&status) {
                return None;
            }
            event.http = Some(HttpMeta {
                method: BoundedStr::new(&captures[2]),
                path: safe_path(&captures[3]),
                status,
                user_agent: BoundedStr::new(&captures[5]),
                evidence: Some(inspect_http(&captures[3], &captures[5])),
            });
            event.verified_src = true;
            event.dst_port = Some(80);
            event.raw = BoundedStr::new("nginx request; query, headers and credentials omitted");
            Some(event)
        }
        ParserKind::Json => {
            let mut event: Event = serde_json::from_str(line).ok()?;
            event.verified_src = false;
            event.sensor = BoundedStr::new("json_log");
            event.raw = BoundedStr::new("JSON event; original raw evidence omitted");
            if let Some(http) = &mut event.http {
                http.path = safe_path(http.path.as_str());
                // A JSON payload cannot assert trusted pre-redaction evidence.
                http.evidence = None;
            }
            Some(event)
        }
    }
}

async fn emit(
    parser: ParserKind,
    bytes: &[u8],
    tx: &mpsc::Sender<Event>,
    shutdown: &CancellationToken,
) -> bool {
    if let Ok(line) = std::str::from_utf8(bytes) {
        if let Some(event) = parse(parser, line.trim_end_matches('\r')) {
            return tokio::select! { _ = shutdown.cancelled() => false, result = tx.send(event) => result.is_ok() };
        }
    }
    true
}

#[derive(Default)]
struct Lines {
    pending: Vec<u8>,
    oversized: bool,
}
impl Lines {
    async fn accept(
        &mut self,
        bytes: &[u8],
        parser: ParserKind,
        tx: &mpsc::Sender<Event>,
        shutdown: &CancellationToken,
    ) -> bool {
        for &byte in bytes {
            if byte == b'\n' {
                if !self.oversized && !emit(parser, &self.pending, tx, shutdown).await {
                    return false;
                }
                self.pending.clear();
                self.oversized = false;
            } else if !self.oversized {
                if self.pending.len() == MAX_LINE_BYTES {
                    self.pending.clear();
                    self.oversized = true;
                } else {
                    self.pending.push(byte);
                }
            }
        }
        true
    }
}

#[cfg(unix)]
fn identity(metadata: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}
#[cfg(not(unix))]
fn identity(metadata: &std::fs::Metadata) -> (u64, u64) {
    (
        metadata
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as u64),
        0,
    )
}

pub async fn file_tail(
    path: &Path,
    parser: ParserKind,
    from_start: bool,
    tx: mpsc::Sender<Event>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut opened: Option<File> = None;
    let mut current_id = (0, 0);
    let mut offset = 0;
    let mut first_open = true;
    let mut lines = Lines::default();
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! { _ = shutdown.cancelled() => return Ok(()), _ = interval.tick() => {} }
        if opened.is_none() {
            // A service can replace its own log path after compromise. Opening
            // a FIFO without O_NONBLOCK can strand Tokio's blocking worker and
            // prevent process shutdown even after the sensor future is aborted.
            let mut options = tokio::fs::OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            let mut file = match options.open(path).await {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).context("opening sensor log"),
            };
            let metadata = file.metadata().await?;
            if !metadata.is_file() {
                bail!("sensor log is not a regular file");
            }
            current_id = identity(&metadata);
            offset = if first_open && !from_start {
                metadata.len()
            } else {
                0
            };
            first_open = false;
            file.seek(std::io::SeekFrom::Start(offset)).await?;
            opened = Some(file);
            lines = Lines::default();
        }
        let file = opened.as_mut().expect("opened above");
        if file.metadata().await?.len() < offset {
            file.seek(std::io::SeekFrom::Start(0)).await?;
            offset = 0;
            lines = Lines::default();
        }
        let mut buffer = [0_u8; 4096];
        // Cap work per poll so an endlessly growing file cannot starve shutdown.
        for _ in 0..64 {
            let count = tokio::select! { _ = shutdown.cancelled() => return Ok(()), result = file.read(&mut buffer) => result? };
            if count == 0 {
                break;
            }
            offset += count as u64;
            if !lines.accept(&buffer[..count], parser, &tx, &shutdown).await {
                return Ok(());
            }
        }
        // Drain the old inode before switching to a renamed/recreated log.
        if let Ok(metadata) = tokio::fs::metadata(path).await {
            if identity(&metadata) != current_id && file.metadata().await?.len() <= offset {
                opened = None;
            }
        }
    }
}

pub async fn run(
    config: SensorConfig,
    tx: mpsc::Sender<Event>,
    shutdown: CancellationToken,
) -> Result<()> {
    match config.kind {
        SensorKind::FileTail => {
            file_tail(
                config.path.as_deref().context("file_tail requires path")?,
                config.parser,
                config.from_start,
                tx,
                shutdown,
            )
            .await
        }
        SensorKind::Journald => {
            if config.units.is_empty() {
                bail!("journald requires explicit units");
            }
            let executable = ["/usr/bin/journalctl", "/bin/journalctl"]
                .into_iter()
                .find(|path| Path::new(path).is_file())
                .context("trusted journalctl executable unavailable")?;
            let mut command = tokio::process::Command::new(executable);
            command
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LC_ALL", "C");
            // `short` retains sshd[pid]:, which authenticates the parser's format.
            // `cat` emits MESSAGE alone and would discard the required identifier.
            command.args(["--follow", "--output=short", "--no-pager", "--lines=0"]);
            for unit in &config.units {
                if unit.is_empty()
                    || unit.len() > 128
                    || !unit
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "@._:-".contains(c))
                {
                    bail!("invalid journald unit");
                }
                command.arg(format!("--unit={unit}"));
            }
            let mut child = command
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .context("starting journalctl")?;
            let mut stdout = child.stdout.take().context("journalctl stdout")?;
            let mut buffer = [0_u8; 4096];
            let mut lines = Lines::default();
            loop {
                let count = tokio::select! { _ = shutdown.cancelled() => { child.kill().await.ok(); return Ok(()); }, result = stdout.read(&mut buffer) => result? };
                if count == 0 {
                    bail!("journalctl exited: {}", child.wait().await?);
                }
                if !lines
                    .accept(&buffer[..count], config.parser, &tx, &shutdown)
                    .await
                {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SSH: &str = "Nov 30 host sshd[123]: Failed password for invalid user root from 192.0.2.8 port 30000 ssh2 [preauth]";

    #[test]
    fn ssh_and_nginx_bound_and_redact() {
        let event = parse(ParserKind::Ssh, SSH).unwrap();
        assert!(event.verified_src);
        assert_eq!(event.user.unwrap().as_str(), "root");
        assert_eq!(event.src.unwrap().to_string(), "192.0.2.8");
        let event = parse(ParserKind::Nginx, r#"198.51.100.4 - - [30/Nov/2026:10:00:00 +0000] "GET /wp-admin?password=secret HTTP/1.1" 404 12 "-" "scanner""#).unwrap();
        assert_eq!(event.http.unwrap().path.as_str(), "/wp-admin");
        assert!(!event.raw.as_str().contains("secret"));
        assert!(parse(ParserKind::Ssh, &"a".repeat(MAX_LINE_BYTES + 1)).is_none());
        assert!(parse(
            ParserKind::Ssh,
            "Failed password for root from invalid-ip port 22 ssh2"
        )
        .is_none());
    }

    #[test]
    fn json_cannot_claim_verified_source() {
        let mut event = parse(ParserKind::Ssh, SSH).unwrap();
        event.raw = BoundedStr::new("password=secret");
        let parsed = parse(ParserKind::Json, &serde_json::to_string(&event).unwrap()).unwrap();
        assert!(!parsed.verified_src);
        assert!(!parsed.raw.as_str().contains("secret"));
        event.http = Some(HttpMeta {
            evidence: Some(inspect_http("/.env", "nuclei")),
            ..Default::default()
        });
        let parsed = parse(ParserKind::Json, &serde_json::to_string(&event).unwrap()).unwrap();
        assert!(parsed.http.unwrap().evidence.is_none());
    }

    #[test]
    fn nginx_query_signatures_survive_query_redaction_as_flags_only() {
        let event = parse(ParserKind::Nginx, r#"198.51.100.4 - - [30/Nov/2026:10:00:00 +0000] "GET /search?file=../../etc/passwd&token=private-query-value HTTP/1.1" 404 12 "-" "nuclei""#).unwrap();
        let metadata = event.http.as_ref().unwrap();
        assert_eq!(metadata.path.as_str(), "/search");
        let evidence = metadata.evidence.unwrap();
        assert!(evidence.traversal);
        assert!(evidence.scanner);
        let serialized = serde_json::to_string(&event).unwrap();
        assert!(!serialized.contains("private-query-value"));
        assert!(!serialized.contains("/etc/passwd"));
    }

    #[test]
    fn ssh_username_cannot_frame_a_different_peer() {
        let injected = "Nov 30 12:00:00 host sshd[123]: Failed password for invalid user a sshd[999]: Failed password for root from 198.51.100.9 port 1234 ssh2 from 192.0.2.8 port 30000 ssh2 [preauth]";
        let event = parse(ParserKind::Ssh, injected).unwrap();
        assert_eq!(event.src.unwrap().to_string(), "192.0.2.8");
        assert!(event.verified_src);
        let nested_peer = "sshd[123]: Failed password for invalid user root from 198.51.100.9 port 1234 ssh2 from 2001:db8::8 port 30000 ssh2";
        assert_eq!(
            parse(ParserKind::Ssh, nested_peer)
                .unwrap()
                .src
                .unwrap()
                .to_string(),
            "2001:db8::8"
        );
        assert!(parse(ParserKind::Ssh,"untrusted message sshd[999]: Failed password for root from 198.51.100.9 port 1234 ssh2").is_none());
        assert!(parse(ParserKind::Ssh,"sshd[123]: Failed password for root from 192.0.2.8 port 30000 ssh2 attacker-controlled suffix").is_none());
    }

    #[tokio::test]
    async fn oversized_lines_resynchronize_without_unbounded_memory() {
        let (tx, mut rx) = mpsc::channel(2);
        let shutdown = CancellationToken::new();
        let mut lines = Lines::default();
        for _ in 0..10 {
            assert!(
                lines
                    .accept(&[b'x'; 4096], ParserKind::Ssh, &tx, &shutdown)
                    .await
            );
        }
        assert!(lines.pending.len() <= MAX_LINE_BYTES);
        assert!(
            lines
                .accept(
                    format!("\n{SSH}\n").as_bytes(),
                    ParserKind::Ssh,
                    &tx,
                    &shutdown
                )
                .await
        );
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn follows_rotation_and_truncation() {
        let dir = std::env::temp_dir().join(format!(
            "sentinel-sensor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        tokio::fs::create_dir_all(&dir).await.unwrap();
        let path = dir.join("auth.log");
        tokio::fs::write(&path, format!("{SSH}\n")).await.unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let shutdown = CancellationToken::new();
        let task = tokio::spawn({
            let path = path.clone();
            let shutdown = shutdown.clone();
            async move { file_tail(&path, ParserKind::Ssh, true, tx, shutdown).await }
        });
        assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .is_some());
        tokio::fs::rename(&path, dir.join("auth.log.1"))
            .await
            .unwrap();
        tokio::fs::write(&path, format!("{SSH}\n")).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .is_some());
        tokio::fs::write(&path, "").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        tokio::fs::write(&path, format!("{SSH}\n")).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .is_some());
        shutdown.cancel();
        task.await.unwrap().unwrap();
        tokio::fs::remove_dir_all(&dir).await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_regular_and_symlink_logs_fail_without_stranding_shutdown() {
        let base = std::env::temp_dir().join(format!(
            "sentinel-log-types-{}-{}",
            std::process::id(),
            sentinel_core::unix_ms()
        ));
        std::fs::create_dir(&base).unwrap();
        let fifo = base.join("fifo.log");
        let mkfifo = ["/usr/bin/mkfifo", "/bin/mkfifo"]
            .iter()
            .find(|p| std::path::Path::new(p).is_file())
            .unwrap();
        assert!(std::process::Command::new(mkfifo)
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let (tx, _rx) = mpsc::channel(1);
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            file_tail(
                &fifo,
                ParserKind::Ssh,
                true,
                tx.clone(),
                CancellationToken::new(),
            ),
        )
        .await;
        assert!(
            result.is_ok(),
            "FIFO open blocked beyond the sensor deadline"
        );
        assert!(result
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("regular file"));
        let file = base.join("real.log");
        std::fs::write(&file, SSH).unwrap();
        let link = base.join("link.log");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            file_tail(&link, ParserKind::Ssh, true, tx, CancellationToken::new()),
        )
        .await;
        assert!(result.is_ok());
        assert!(result.unwrap().is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}

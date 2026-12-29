#![forbid(unsafe_code)]
//! Minimal privilege boundary: authenticated Unix peer, typed single-IP blocks only.
use anyhow::{bail, ensure, Context, Result};
use sentinel_core::{contains_ip, Config};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::VecDeque, net::IpAddr, path::Path, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

pub mod authority;
mod feeds;
pub mod remediation;
pub use feeds::{FeedReplaceRequest, KernelFeedEntry};

const MAX_FRAME: u64 = 2048;
const MAX_REPLY: u64 = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockRequest {
    pub target: IpAddr,
    pub ttl_secs: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub applied: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireRequest {
    Block(BlockRequest),
    FeedStatus(FeedStatusRequest),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeedStatusRequest {
    feed_status: bool,
}

/// Deprecated raw updates carry no firewall authority. Use independent status.
pub async fn request_feeds(_socket: &Path, _entries: Vec<KernelFeedEntry>) -> Result<Reply> {
    bail!("raw feed replacement IPC is disabled; the enforcer validates its own root-owned sources")
}
pub async fn request_feed_status(socket: &Path) -> Result<Reply> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = UnixStream::connect(socket).await?;
        stream.write_all(b"{\"feed_status\":true}\n").await?;
        let mut line = String::new();
        BufReader::new(stream.take(MAX_REPLY))
            .read_line(&mut line)
            .await?;
        ensure!(line.ends_with('\n'), "incomplete feed status response");
        Ok(serde_json::from_str(&line)?)
    })
    .await
    .context("feed status deadline exceeded")?
}

pub async fn request(socket: &Path, block: BlockRequest) -> Result<Reply> {
    // Two deadline-bounded nft transactions may be needed (list + replacement).
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = UnixStream::connect(socket).await?;
        let mut frame = serde_json::to_vec(&block)?;
        frame.push(b'\n');
        stream.write_all(&frame).await?;
        let mut reader = BufReader::new(stream.take(MAX_FRAME));
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        ensure!(line.ends_with('\n'), "unterminated enforcer reply");
        Ok(serde_json::from_str(&line)?)
    })
    .await
    .context("enforcer deadline exceeded")?
}

/// JSON objects contain only typed IPs and integers; no shell is involved.
pub fn initialization() -> Value {
    let mut commands = vec![
        json!({"create":{"table":{"family":"inet","name":"sentineld"}}}),
        json!({"add":{"chain":{"family":"inet","table":"sentineld","name":"input","type":"filter","hook":"input","prio":-10,"policy":"accept"}}}),
    ];
    for (name, kind, protocol) in [
        ("blocked_v4", "ipv4_addr", "ip"),
        ("blocked_v6", "ipv6_addr", "ip6"),
    ] {
        commands.push(json!({"add":{"set":{"family":"inet","table":"sentineld","name":name,"type":kind,"flags":["timeout"],"size":65536}}}));
        commands.push(json!({"add":{"rule":{"family":"inet","table":"sentineld","chain":"input","expr":[
            {"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"saddr"}},"right":format!("@{name}")}},
            {"counter":null},{"drop":null}
        ],"comment":format!("sentineld {name} v1")}}}));
    }
    commands.extend(feeds::initialization_commands());
    json!({"nftables":commands})
}

pub fn block_transaction(block: &BlockRequest, replace: bool) -> Value {
    let block = BlockRequest {
        target: canonical_ip(block.target),
        ttl_secs: block.ttl_secs,
    };
    let name = if block.target.is_ipv4() {
        "blocked_v4"
    } else {
        "blocked_v6"
    };
    let mut commands = vec![];
    if replace {
        commands.push(json!({"delete":{"element":{"family":"inet","table":"sentineld","name":name,"elem":[block.target.to_string()]}}}));
    }
    commands.push(
        json!({"add":{"element":{"family":"inet","table":"sentineld","name":name,
        "elem":[{"elem":{"val":block.target.to_string(),"timeout":block.ttl_secs}}]}}}),
    );
    json!({"nftables":commands})
}

pub struct Guard {
    config: Config,
    protected: Vec<IpAddr>,
    recent: VecDeque<u64>,
}

impl Guard {
    pub fn new(config: Config, protected: Vec<IpAddr>) -> Self {
        let mut protected: Vec<_> = protected.into_iter().map(canonical_ip).collect();
        protected.sort_unstable();
        protected.dedup();
        Self {
            config,
            protected,
            recent: VecDeque::new(),
        }
    }

    pub fn check(&mut self, cmd: &BlockRequest, now: u64) -> Result<()> {
        let ip = canonical_ip(cmd.target);
        ensure!(
            !self.config.is_allowlisted(ip) && !self.protected.contains(&ip),
            "protected address"
        );
        ensure!(
            !self
                .config
                .shared_sources
                .iter()
                .any(|n| contains_ip(n, ip)),
            "shared source"
        );
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback(),
            "invalid block target"
        );
        ensure!(
            !matches!(ip, IpAddr::V4(v) if v.is_broadcast() || v.is_link_local()),
            "invalid IPv4 target"
        );
        ensure!(
            !matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local()),
            "invalid IPv6 target"
        );
        ensure!(
            cmd.ttl_secs > 0 && cmd.ttl_secs <= self.config.policy.max_ttl_secs.min(86400),
            "TTL outside policy"
        );
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= 60)
        {
            self.recent.pop_front();
        }
        ensure!(
            self.recent.len() < self.config.policy.max_blocks_per_minute,
            "enforcer circuit breaker"
        );
        self.recent.push_back(now);
        Ok(())
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

pub async fn nft(path: &Path, doc: &Value) -> Result<Value> {
    let mut child = tokio::process::Command::new(path)
        .args(["-j", "-f", "-"])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("starting nft")?;
    let operation = async move {
        let mut stdin = child.stdin.take().context("nft stdin")?;
        stdin.write_all(&serde_json::to_vec(doc)?).await?;
        drop(stdin);
        Ok::<_, anyhow::Error>(child.wait_with_output().await?)
    };
    let output = tokio::time::timeout(Duration::from_secs(3), operation)
        .await
        .context("nft whole-operation timeout")??;
    ensure!(
        output.status.success(),
        "nft rejected transaction: {}",
        String::from_utf8_lossy(&output.stderr)
            .chars()
            .take(512)
            .collect::<String>()
    );
    if output.stdout.is_empty() {
        Ok(Value::Null)
    } else {
        Ok(serde_json::from_slice(&output.stdout)?)
    }
}

pub async fn initialize(path: &Path) -> Result<()> {
    // On restart preserve all existing kernel deadlines. Unexpected schema is a hard error.
    let tables = nft(
        path,
        &json!({"nftables":[{"list":{"tables":{"family":"inet"}}}]}),
    )
    .await?;
    let exists = tables["nftables"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v["table"]["name"] == "sentineld"));
    if !exists {
        nft(path, &initialization()).await?;
    } else {
        let existing = nft(
            path,
            &json!({"nftables":[{"list":{"table":{"family":"inet","name":"sentineld"}}}]}),
        )
        .await?;
        let has_feeds = existing["nftables"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v["set"]["name"] == "feed_v4"));
        if !has_feeds {
            nft(path, &json!({"nftables":feeds::initialization_commands()})).await?;
        }
    }
    let table = nft(
        path,
        &json!({"nftables":[{"list":{"table":{"family":"inet","name":"sentineld"}}}]}),
    )
    .await?;
    validate_table(&table)
}

fn validate_table(table: &Value) -> Result<()> {
    let entries = table["nftables"]
        .as_array()
        .context("invalid nft table response")?;
    ensure!(
        entries.iter().any(|v| v["table"]["name"] == "sentineld"
            && v["table"]["family"] == "inet"
            && !v["table"]["flags"]
                .as_array()
                .is_some_and(|a| a.iter().any(|f| f == "dormant"))),
        "unexpected nft table"
    );
    for (name, kind) in [("blocked_v4", "ipv4_addr"), ("blocked_v6", "ipv6_addr")] {
        ensure!(
            entries.iter().any(|v| v["set"]["name"] == name
                && v["set"]["type"] == kind
                && v["set"]["flags"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|f| f == "timeout"))),
            "unexpected nft set {name}"
        );
    }
    ensure!(
        entries.iter().any(|v| v["chain"]["name"] == "input"
            && v["chain"]["hook"] == "input"
            && v["chain"]["prio"] == -10
            && v["chain"]["type"] == "filter"
            && v["chain"]["policy"] == "accept"),
        "unexpected nft chain"
    );
    ensure!(
        entries.iter().filter(|v| v.get("rule").is_some()).count() == 6,
        "unexpected nft rules in owned table"
    );
    for (name, protocol) in [("blocked_v4", "ip"), ("blocked_v6", "ip6")] {
        ensure!(
            entries.iter().any(|v| {
                let rule = &v["rule"];
                rule["chain"] == "input"
                    && rule["expr"].as_array().is_some_and(|expr| {
                        expr.iter().any(|e| {
                            e["match"]["left"]["payload"]["protocol"] == protocol
                                && e["match"]["left"]["payload"]["field"] == "saddr"
                                && e["match"]["op"] == "=="
                                && e["match"]["right"] == format!("@{name}")
                        }) && expr
                            .iter()
                            .any(|e| e.as_object().is_some_and(|o| o.contains_key("drop")))
                    })
            }),
            "missing nft rule {name}"
        );
    }
    ensure!(
        entries.iter().any(|v| v["chain"]["name"] == "output"
            && v["chain"]["hook"] == "output"
            && v["chain"]["prio"] == -10
            && v["chain"]["policy"] == "accept"),
        "unexpected feed output chain"
    );
    for (name, kind, protocol) in [
        ("feed_v4", "ipv4_addr", "ip"),
        ("feed_v6", "ipv6_addr", "ip6"),
    ] {
        ensure!(
            entries.iter().any(|v| v["set"]["name"] == name
                && v["set"]["type"] == kind
                && v["set"]["flags"]
                    .as_array()
                    .is_some_and(|flags| flags.iter().any(|f| f == "interval")
                        && flags.iter().any(|f| f == "timeout"))),
            "invalid feed set {name}"
        );
        for (chain, field) in [("input", "saddr"), ("output", "daddr")] {
            ensure!(
                entries.iter().any(|v| v["rule"]["chain"] == chain
                    && v["rule"]["expr"]
                        .as_array()
                        .is_some_and(|expr| expr.len() == 3
                            && expr[0]["match"]["op"] == "=="
                            && expr[0]["match"]["left"]["payload"]["protocol"] == protocol
                            && expr[0]["match"]["left"]["payload"]["field"] == field
                            && expr[0]["match"]["right"] == format!("@{name}")
                            && expr[2].get("drop").is_some())),
                "missing feed {name} {chain} rule"
            );
        }
    }
    Ok(())
}

pub async fn apply(path: &Path, block: &BlockRequest) -> Result<()> {
    let block = BlockRequest {
        target: canonical_ip(block.target),
        ttl_secs: block.ttl_secs,
    };
    let name = if block.target.is_ipv4() {
        "blocked_v4"
    } else {
        "blocked_v6"
    };
    let set = nft(
        path,
        &json!({"nftables":[{"list":{"set":{"family":"inet","table":"sentineld","name":name}}}]}),
    )
    .await?;
    let remaining = existing_expiry(&set, block.target)?;
    // A shorter block request must never become an implicit unblock capability.
    if remaining.is_some_and(|seconds| block.ttl_secs as f64 <= seconds.ceil()) {
        return Ok(());
    }
    let exists = remaining.is_some();
    // A concurrently expiring element can reject replacement. Retrying add never widens a block.
    if let Err(e) = nft(path, &block_transaction(&block, exists)).await {
        if !exists {
            return Err(e);
        }
        nft(path, &block_transaction(&block, false)).await?;
    }
    Ok(())
}

fn existing_expiry(set: &Value, target: IpAddr) -> Result<Option<f64>> {
    let entries = set["nftables"]
        .as_array()
        .context("invalid nft set response")?;
    let target = target.to_string();
    for entry in entries {
        if entry["set"].is_null() || entry["set"]["elem"].is_null() {
            continue;
        }
        let elements = entry["set"]["elem"]
            .as_array()
            .context("invalid nft elements response")?;
        for element in elements {
            let matched = element.as_str() == Some(target.as_str())
                || element["elem"]["val"].as_str() == Some(target.as_str());
            if matched {
                let seconds = element["elem"]["expires"].as_f64().context(
                    "existing nft element lacks a remaining deadline; refusing replacement",
                )?;
                ensure!(seconds.is_finite() && seconds >= 0.0, "invalid nft expiry");
                return Ok(Some(seconds));
            }
        }
    }
    Ok(None)
}

/// Discover addresses in the enforcer's network namespace, never from a database or model.
pub async fn host_protection(ip_path: &Path) -> Result<Vec<IpAddr>> {
    let mut protected = vec![];
    for args in [
        vec!["-j", "address", "show"],
        vec!["-j", "-4", "route", "show", "table", "all", "default"],
        vec!["-j", "-6", "route", "show", "table", "all", "default"],
        // Routes with nhid refer to this separate kernel nexthop table.
        vec!["-j", "nexthop", "show"],
    ] {
        let mut cmd = tokio::process::Command::new(ip_path);
        cmd.args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(3), cmd.output()).await??;
        ensure!(
            output.status.success(),
            "cannot discover local addresses/gateways"
        );
        let value: Value = serde_json::from_slice(&output.stdout)?;
        protected.extend(protected_from_ip_json(&value)?);
    }
    protected.sort_unstable();
    protected.dedup();
    ensure!(!protected.is_empty(), "no local addresses discovered");
    Ok(protected)
}

fn protected_from_ip_json(value: &Value) -> Result<Vec<IpAddr>> {
    let mut protected = Vec::new();
    for row in value.as_array().context("ip JSON must be array")? {
        collect_nexthop(row, &mut protected)?;
        if let Some(addrs) = row["addr_info"].as_array() {
            for address in addrs {
                for field in ["local", "peer"] {
                    if let Some(ip) = address[field].as_str() {
                        // Point-to-point peer addresses may include their prefix length.
                        let ip = ip.split('/').next().unwrap_or(ip);
                        protected.push(canonical_ip(ip.parse()?));
                    }
                }
            }
        }
    }
    Ok(protected)
}

fn collect_nexthop(row: &Value, protected: &mut Vec<IpAddr>) -> Result<()> {
    if let Some(ip) = row["gateway"].as_str() {
        protected.push(canonical_ip(ip.parse()?));
    }
    if let Some(ip) = row["via"].as_str().or_else(|| row["via"]["addr"].as_str()) {
        protected.push(canonical_ip(ip.parse()?));
    }
    // Multipath route objects embed multiple independently selected gateways.
    if let Some(hops) = row["nexthops"].as_array() {
        for hop in hops {
            collect_nexthop(hop, protected)?;
        }
    }
    Ok(())
}

pub async fn serve(
    config: Config,
    allowed_uid: u32,
    nft_path: &Path,
    protected: Vec<IpAddr>,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<()> {
    let status = authority::new_status(false);
    serve_with_status(config, allowed_uid, nft_path, protected, status, cancel).await
}

pub async fn serve_with_status(
    config: Config,
    allowed_uid: u32,
    nft_path: &Path,
    protected: Vec<IpAddr>,
    feed_status: authority::FeedStatus,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    ensure!(cfg!(target_os = "linux"), "enforcement requires Linux");
    let socket = config.enforcer_socket.clone();
    let parent = socket.parent().context("socket parent")?;
    ensure!(
        parent.is_dir(),
        "socket parent must be pre-created by systemd"
    );
    if let Ok(meta) = std::fs::symlink_metadata(&socket) {
        ensure!(
            meta.file_type().is_socket(),
            "refusing to replace non-socket"
        );
        if UnixStream::connect(&socket).await.is_ok() {
            bail!("enforcer already running");
        }
        std::fs::remove_file(&socket)?;
    }
    let listener = tokio::net::UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660))?;
    let mut guard = Guard::new(config, protected);
    let started = std::time::Instant::now();
    // Sequential, deadline-bounded command handling prevents an unbounded privileged task fanout.
    loop {
        let (mut stream, _) = tokio::select! {
            _ = cancel.cancelled() => break,
            accepted = listener.accept() => accepted?,
        };
        let peer = stream.peer_cred()?;
        if peer.uid() != allowed_uid {
            tracing::warn!(uid = peer.uid(), "rejected enforcer peer");
            continue;
        }
        let received = tokio::time::timeout(Duration::from_secs(1), async {
            let mut reader = BufReader::new((&mut stream).take(MAX_FRAME));
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            ensure!(line.ends_with('\n'), "incomplete or oversized frame");
            Ok::<WireRequest, anyhow::Error>(serde_json::from_str(&line)?)
        })
        .await;
        let result = match received {
            Ok(Ok(WireRequest::Block(mut command))) => {
                command.target = canonical_ip(command.target);
                match guard.check(&command, started.elapsed().as_secs()) {
                    Ok(()) => {
                        let r = apply(nft_path, &command).await;
                        tracing::info!(target=%command.target,ttl=command.ttl_secs,applied=r.is_ok(),"enforcer block");
                        r
                    }
                    Err(e) => Err(e),
                }
            }
            Ok(Ok(WireRequest::FeedStatus(command))) => {
                if !command.feed_status {
                    Err(anyhow::anyhow!("feed_status must be true"))
                } else {
                    let value = feed_status
                        .lock()
                        .map_err(|_| anyhow::anyhow!("feed status lock poisoned"))?
                        .clone();
                    let reply = Reply {
                        applied: value["applied"] == true,
                        reason: "independently validated enforcer feed status".into(),
                        data: Some(value),
                    };
                    let mut bytes = serde_json::to_vec(&reply)?;
                    bytes.push(b'\n');
                    let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&bytes))
                        .await;
                    continue;
                }
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(anyhow::anyhow!("command deadline exceeded")),
        };
        let reply = Reply {
            data: None,
            applied: result.is_ok(),
            reason: result
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "kernel block applied".into()),
        };
        if !reply.applied {
            tracing::warn!(reason=%reply.reason,"enforcer refused command");
        }
        let mut bytes = serde_json::to_vec(&reply)?;
        bytes.push(b'\n');
        let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&bytes)).await;
    }
    std::fs::remove_file(socket)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protocol_is_single_ip_only_and_closed() {
        for bad in [
            r#"{"target":"10.1.2.0/24","ttl_secs":600}"#,
            r#"{"target":"1.2.3.4","ttl_secs":600,"command":"flush ruleset"}"#,
            r#"{"target":"1.2.3.4;flush ruleset","ttl_secs":600}"#,
        ] {
            assert!(serde_json::from_str::<BlockRequest>(bad).is_err());
        }
    }
    #[test]
    fn mapped_loopback_normalizes() {
        assert_eq!(
            canonical_ip("::ffff:127.0.0.1".parse().unwrap()),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }
    #[test]
    fn generated_transactions_only_touch_owned_objects() {
        let doc = initialization().to_string();
        assert!(!doc.contains("flush"));
        assert!(doc.contains("sentineld"));
        let b = BlockRequest {
            target: "192.0.2.8".parse().unwrap(),
            ttl_secs: 600,
        };
        let update = block_transaction(&b, true);
        assert_eq!(update["nftables"].as_array().unwrap().len(), 2);
        assert_eq!(
            update["nftables"][1]["add"]["element"]["elem"][0]["elem"]["timeout"],
            600
        );
    }

    fn command(ip: &str, ttl_secs: u32) -> BlockRequest {
        BlockRequest {
            target: ip.parse().unwrap(),
            ttl_secs,
        }
    }

    #[test]
    fn guard_protects_config_host_shared_and_mapped_addresses() {
        let cfg = Config {
            allowlist: vec![
                "192.0.2.0/24".parse().unwrap(),
                "::ffff:203.0.113.0/120".parse().unwrap(),
            ],
            shared_sources: vec!["::ffff:198.51.100.0/120".parse().unwrap()],
            ..Default::default()
        };
        let mut guard = Guard::new(
            cfg,
            vec![
                "::ffff:10.1.2.3".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ],
        );
        for ip in [
            "192.0.2.1",
            "::ffff:192.0.2.1",
            "203.0.113.1",
            "198.51.100.1",
            "::ffff:198.51.100.1",
            "10.1.2.3",
            "::ffff:10.1.2.3",
            "2001:db8::1",
        ] {
            assert!(guard.check(&command(ip, 600), 0).is_err(), "{ip}");
        }
        guard.check(&command("198.18.0.1", 600), 0).unwrap();
    }

    #[test]
    fn guard_rejects_special_addresses_and_invalid_ttl_without_spending_budget() {
        let mut cfg = Config::default();
        cfg.policy.max_blocks_per_minute = 2;
        cfg.policy.max_ttl_secs = 600;
        let mut guard = Guard::new(cfg, vec![]);
        for ip in [
            "127.0.0.2",
            "::1",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "169.254.1.2",
            "fe80::1",
        ] {
            assert!(guard.check(&command(ip, 600), 0).is_err(), "{ip}");
        }
        for ttl in [0, 601, 86_401, u32::MAX] {
            assert!(guard.check(&command("192.0.2.1", ttl), 0).is_err());
        }
        guard.check(&command("192.0.2.1", 600), 0).unwrap();
        guard.check(&command("192.0.2.2", 1), 0).unwrap();
        assert!(guard.check(&command("192.0.2.3", 1), 59).is_err());
        guard.check(&command("192.0.2.3", 1), 60).unwrap();
    }

    #[test]
    fn gateway_discovery_includes_multipath_policy_routes_and_nexthop_objects() {
        let rows = json!([
            {"addr_info":[{"local":"192.0.2.2"},{"local":"::ffff:192.0.2.3","peer":"192.0.2.4/32"}]},
            {"table":100,"dst":"default","gateway":"192.0.2.1"},
            {"dst":"default","nexthops":[{"gateway":"198.51.100.1"},{"via":{"family":"inet6","addr":"2001:db8::1"}}]},
            {"id":5,"gateway":"203.0.113.1"},
            {"id":6,"group":[{"id":5,"weight":1}]}
        ]);
        let protected = protected_from_ip_json(&rows).unwrap();
        for ip in [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
            "198.51.100.1",
            "2001:db8::1",
            "203.0.113.1",
        ] {
            assert!(protected.contains(&ip.parse().unwrap()), "{ip}");
        }
        assert!(protected_from_ip_json(&json!({})).is_err());
    }

    #[test]
    fn nft_schema_rejects_dormancy_wrong_policy_or_extra_rules() {
        let doc = initialization();
        let rows: Vec<_> = doc["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|command| {
                command
                    .as_object()
                    .unwrap()
                    .values()
                    .next()
                    .unwrap()
                    .clone()
            })
            .collect();
        let valid = json!({"nftables":rows});
        validate_table(&valid).unwrap();
        let mut wrong = valid.clone();
        wrong["nftables"][0]["table"]["flags"] = json!(["dormant"]);
        assert!(validate_table(&wrong).is_err());
        wrong = valid.clone();
        wrong["nftables"][1]["chain"]["policy"] = json!("drop");
        assert!(validate_table(&wrong).is_err());
        wrong = valid;
        wrong["nftables"]
            .as_array_mut()
            .unwrap()
            .push(json!({"rule":{"chain":"input","expr":[{"accept":null}]}}));
        assert!(validate_table(&wrong).is_err());
    }

    #[test]
    fn ipv6_mapped_transactions_use_ipv4_set_and_seconds() {
        let doc = block_transaction(&command("::ffff:192.0.2.8", 600), false);
        let element = &doc["nftables"][0]["add"]["element"];
        assert_eq!(element["name"], "blocked_v4");
        assert_eq!(element["elem"][0]["elem"]["val"], "192.0.2.8");
        assert_eq!(element["elem"][0]["elem"]["timeout"], 600);
        let doc = block_transaction(&command("2001:db8::8", 600), false);
        assert_eq!(doc["nftables"][0]["add"]["element"]["name"], "blocked_v6");
    }

    #[tokio::test]
    async fn existing_block_cannot_be_shortened_by_privileged_protocol() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("nft");
        let captured = dir.path().join("mutations");
        let response = json!({"nftables":[{"set":{"name":"blocked_v4","elem":[{"elem":{"val":"192.0.2.8","timeout":86400,"expires":86399}}]}}]});
        std::fs::write(&executable, format!("#!/bin/sh\npayload=$(/bin/cat)\ncase \"$payload\" in\n  *'\"list\"'*) printf '%s\\n' '{}' ;;\n  *) printf '%s\\n' \"$payload\" >> '{}' ;;\nesac\n",response,captured.display())).unwrap();
        std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        apply(&executable, &command("192.0.2.8", 1)).await.unwrap();
        assert!(
            !captured.exists(),
            "a shorter request must not delete or replace the block"
        );
        apply(&executable, &command("192.0.2.8", 86400))
            .await
            .unwrap();
        assert!(
            captured.exists(),
            "a genuine extension can replace atomically"
        );
    }
    #[test]
    fn raw_feed_frames_cannot_gain_firewall_authority() {
        for raw in [
            r#"{"feed_replace":[{"prefix":"192.0.2.0/24","expires_at_ms":2000000}]}"#,
            r#"{"feed_status":true,"feed_replace":[]}"#,
            r#"{"target":"192.0.2.1","ttl_secs":600,"feed_replace":[]}"#,
        ] {
            assert!(serde_json::from_str::<WireRequest>(raw).is_err());
        }
        assert!(serde_json::from_str::<WireRequest>(r#"{"feed_status":true}"#).is_ok());
        let legacy: Reply = serde_json::from_str(r#"{"applied":true,"reason":"legacy"}"#).unwrap();
        assert!(legacy.data.is_none());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn nft_deadline_includes_a_child_that_never_reads_stdin() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("nft");
        std::fs::write(&fake, b"#!/bin/sh\nexec /bin/sleep 20\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let started = std::time::Instant::now();
        let result = nft(&fake, &json!({"large":"x".repeat(2*1024*1024)})).await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

# SynapCores Sentinel

**Host protection for Linux servers.** Sentinel watches your SSH and web logs,
blocks attackers with expiring firewall rules, runs decoy services that expose
scanners, pulls in trusted threat feeds, and can ask a local AI model for a
second opinion on suspicious activity. It is written in Rust and runs entirely on
your own servers, with no cloud account required.

- **Detects** brute force, credential stuffing, password spraying, exploit probes, path and port scans
- **Blocks** with time-limited nftables rules, applied by a separate privileged enforcer
- **Decoys** (honeypots) that look like an old Apache server and record who probes them
- **Threat feeds** from Spamhaus DROP and blocklist.de, enabled automatically
- **AI triage** through a self-hosted [SynapCores](https://synapcores.com) engine (optional)
- **Dashboard** with live activity, decisions and daily reports
- **Fleet mode** to share signed block recommendations across servers over mutual TLS

## Quick start

Download the archive for your system from the
[Releases](https://github.com/SynapCores/synapcores-sentinel/releases) page, then
verify and run it:

| System | Package |
| --- | --- |
| Linux, Intel/AMD x86-64 | `sentineld-<version>-linux-x86_64.tar.gz` |
| Linux, ARM64 | `sentineld-<version>-linux-aarch64.tar.gz` |
| macOS, Apple Silicon | `sentineld-<version>-macos-arm64.tar.gz` |

```sh
sha256sum -c sentineld-0.2.0-linux-x86_64.tar.gz.sha256   # macOS: shasum -a 256 -c
tar -xzf sentineld-0.2.0-linux-x86_64.tar.gz
cd sentineld-0.2.0-linux-x86_64
./bin/sentineld
```

That's it. On first run Sentinel:

1. Scans the machine (OS, services, listeners, SSH and firewall settings).
2. Creates a private configuration and picks the sensors and decoy ports that fit.
3. Starts in **dry-run**: it reports what it would block, without blocking anything.
4. Prints the address of your local dashboard.
5. Proposes a hardening plan, which it applies only after you approve it.

Linux packages run on Ubuntu 22.04 or newer (glibc 2.35+). On macOS everything
works except firewall enforcement, which needs Linux.

To run Sentinel as a service on a server, follow [Install](docs/INSTALL.md) and the
[Linux deployment runbook](docs/DEPLOYMENT_RUNBOOK.md).

## The dashboard

Open the `/report` address that `sentineld` prints. It shows sensors, attackers,
rules that fired, blocks in force, feed status, AI verdicts and fleet health,
refreshing every 15 seconds. Daily HTML and JSON reports are saved too.

The dashboard listens on localhost only. To view it from another machine, use an
SSH tunnel. More in [Reports](docs/REPORTS.md) and [Remote access](docs/REMOTE_ACCESS.md).

```sh
sentinelctl report /path/audit.jsonl --output ./activity-report
```

## Turning on blocking

Run in dry-run until the decisions look right, then switch your profile to
`mode = "enforce"` and start the enforcer (see [Install](docs/INSTALL.md)).

- Blocks expire on their own. Repeat offenders get longer blocks.
- By default, 5 failed SSH logins within 60 seconds earn a 10-minute block.
- Your management and VPN addresses go on an allowlist and are never blocked.
- The detector runs without firewall rights. Only the small `sentinel-enforcer`
  can touch the firewall, and only its own `sentineld` table.

Rules and thresholds: [Detection policy](docs/DETECTOR_POLICY.md).

## Hardening your server

The first run proposes a reviewed lockdown plan: kernel network settings, SSH
key-only login and no root login (only after confirming your key works), and SSH
file permission fixes. Nothing changes until you approve the plan by its ID, files
are backed up first, and every change can be rolled back.

```sh
sentinelctl lockdown show --plan /private/state/lockdown-plan.json
sudo sentinelctl lockdown apply --plan /private/state/lockdown-plan.json --approve PLAN_ID
sudo sentinelctl lockdown rollback --manifest BACKUP_MANIFEST --approve PLAN_ID
```

Details: [First run](docs/FIRST_RUN.md).

## AI triage with SynapCores

Point Sentinel at a SynapCores engine and a model you've installed in it:

```sh
curl -fsSL https://get.synapcores.com | SYNAPCORES_REF=sentinel-triage sh   # if you don't have one yet
sentinelctl setup --no-prompt --synapcores-url http://127.0.0.1:8080 \
  --token-file /private/synapcores.token --triage-model qwen2.5:7b
sentineld
```

Sentinel then sends ambiguous activity to the model for classification and adds
the verdict to your dashboard. Blocking on the model's say-so is **off by default**;
turn it on with `triage.auto_block = true` once you trust the model. Detection and
blocking never wait on the model. More in [Triage](docs/TRIAGE.md) and
[SynapCores setup](docs/SYNAPCORES.md).

## Threat feeds

Spamhaus DROP (IPv4/IPv6) and blocklist.de are on by default. You can add your own
IP, CIDR or domain lists. Feeds are size-checked and cached, and can be pinned to a
checksum or signature.

```sh
sentinelctl feeds --config /path/config.toml --refresh
```

See [Threat feeds](docs/THREAT_FEEDS.md).

## Fleet

Protect several servers together. One command creates certificates and configs for
a hub and its hosts; hosts report to the hub over mutual TLS, and you can publish
signed, expiring block recommendations to the whole fleet.

```sh
sentinelctl fleet provision ./fleet-pki --hosts edge-a,edge-b --hub-name hub.example.net --days 7
sentineld --config ./fleet-pki/hub.toml
sentinelctl fleet status --config ./fleet-pki/admin.toml
```

See [Fleet](docs/FLEET.md).

## What Sentinel is not

Sentinel protects a host. It is not a WAF, a vulnerability or CVE scanner, or DDoS
protection: no software on a server can absorb a flood that fills its network link,
so put internet-facing servers behind your provider's network protection or a CDN.
See [Flood behaviour](docs/DDOS.md).

## Build from source

Requires Rust 1.88 or newer.

```sh
cargo build --release --workspace --locked
```

Contributors: the test and validation suites are described in
[Validation](docs/VALIDATION.md), and the security review is in
[Security review](docs/SECURITY_REVIEW.md).

## Documentation

[Install](docs/INSTALL.md) ·
[First run](docs/FIRST_RUN.md) ·
[Deployment runbook](docs/DEPLOYMENT_RUNBOOK.md) ·
[Detection policy](docs/DETECTOR_POLICY.md) ·
[Reports](docs/REPORTS.md) ·
[Threat feeds](docs/THREAT_FEEDS.md) ·
[Triage](docs/TRIAGE.md) ·
[SynapCores](docs/SYNAPCORES.md) ·
[Fleet](docs/FLEET.md) ·
[Remote access](docs/REMOTE_ACCESS.md) ·
[Flood behaviour](docs/DDOS.md)

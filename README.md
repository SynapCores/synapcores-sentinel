# SynapCores Sentinel

**Host protection for Linux servers, with AI triage built in.**

Sentinel watches your SSH, web and system logs, blocks attackers with expiring
firewall rules, runs decoy services that expose scanners, pulls in trusted threat
feeds, and asks an AI model to explain what it saw. It is written in Rust, runs on
your own servers, and starts in dry-run so you see every decision before anything
is blocked.

SynapCores is the self-hosted AI engine; Sentinel is the first product built on it.

- **Detects** brute force, credential stuffing, password spraying, exploit probes,
  path and port scans, slow attacks and IPv6 address rotation
- **Blocks** with time-limited nftables rules, applied by a separate privileged
  enforcer
- **Decoys** (honeypots) that look like an old Apache server and record who probes
  them
- **Threat feeds** from Spamhaus DROP and blocklist.de, on by default
- **AI triage** that explains suspicious activity in plain language, through a
  managed SynapCores engine or your own
- **Hardening plan** for SSH and kernel network settings, applied only after you
  approve it
- **Dashboard** with live activity, decisions, AI verdicts and daily reports
- **Fleet mode** to share signed block recommendations across servers over mutual
  TLS

## Quick start

Download the package for your system from the
[Sentinel download page](https://synapcores.com/sentinel):

| System | Package |
| --- | --- |
| Linux, Intel/AMD x86-64 | `sentineld-<version>-linux-x86_64.tar.gz` |
| Linux, ARM64 | `sentineld-<version>-linux-aarch64.tar.gz` |

The 0.4.0 launch downloads target Linux. The older 0.2.0 macOS package is
historical and does not include the new managed AI setup. Current source builds
on macOS support monitoring and reports; firewall enforcement requires Linux.

Verify the checksum, unpack and run:

```sh
sha256sum -c sentineld-<version>-linux-x86_64.tar.gz.sha256   # macOS: shasum -a 256 -c
tar -xzf sentineld-<version>-linux-x86_64.tar.gz
cd sentineld-<version>-linux-x86_64
./bin/sentineld
```

On first run Sentinel:

1. Scans the machine: OS, services, listeners, management addresses, SSH and
   firewall settings.
2. Creates a private configuration and picks the sensors and decoy ports that fit.
3. Offers AI setup (see [AI triage](#ai-triage)).
4. Starts in **dry-run**: it reports what it would block, without blocking anything.
5. Prints the address of your local dashboard.
6. Proposes a hardening plan, which it applies only after you approve it by ID.

Linux packages run on Ubuntu 22.04 or newer (glibc 2.35+) and need no Rust
toolchain. macOS runs discovery, sensors, decoys, feeds, AI triage, reports and
fleet; firewall enforcement uses nftables on Linux.

Useful flags:

```sh
./bin/sentineld --no-prompt              # unattended: leave AI setup and the hardening plan pending
./bin/sentineld --state-dir /private/dir # choose where state and config live
./bin/sentineld --config config.toml     # run an existing profile
./bin/sentineld --check-config --config config.toml
```

To run Sentinel as a service, follow [Install](docs/INSTALL.md) and the
[Linux deployment runbook](docs/DEPLOYMENT_RUNBOOK.md).

## AI triage

Sentinel sends selected, verified activity to an AI model in the background. The
model returns a typed verdict (benign, suspicious or malicious), a category, a
confidence and a short explanation, and the dashboard shows it next to the
decision Sentinel's own policy made.

### Managed setup (recommended)

Give Sentinel a private OpenAI API-key file and it does the rest:

```sh
./bin/sentineld --ai-key-file /private/openai.key
```

Sentinel downloads a pinned, checksum-verified SynapCores engine, starts it as a
private authenticated instance on loopback, and connects it to OpenAI GPT-6.2
Astra. The key file must be owner-only (`0600`) and stays inside Sentinel: the
engine receives a separate, rotating credential, and the key never appears in
the configuration or on a command line. Usage is capped at 100 model requests
per UTC day and 2,048 generated tokens per request. Use `--synapcores-bin
/path/to/synapcores` to reuse an engine you have already verified.

### Your own SynapCores engine

Run triage on your own hardware with a local model:

```sh
curl -fsSL https://get.synapcores.com | SYNAPCORES_REF=sentinel-triage sh
sentinelctl setup --no-prompt --synapcores-url http://127.0.0.1:8080 \
  --token-file /private/synapcores.token --triage-model qwen2.5:7b
./bin/sentineld
```

### How the AI is kept in its lane

- Detection and blocking never wait on the model. Sentinel keeps protecting the
  host through provider outages or an exhausted daily budget.
- **Model-driven blocking is off by default.** Turn it on with
  `triage.auto_block = true` once you have qualified the model on your traffic.
  Even then, a model verdict needs recent local evidence, a confidence threshold,
  the allowlist checks, a single IP and a bounded block time.
- Models cannot run commands, lift blocks or block subnets.
- Every verdict is written to the tamper-evident audit journal.

In our frozen 40-case evaluation, GPT-6.2 Astra returned 40 valid verdicts and
matched 39 of 40 broad labels, with no attack called benign and no benign traffic
called malicious. Full results: [AI qualification](docs/AI_QUALIFICATION.md).

Prefer no AI at all? Run `./bin/sentineld --without-ai`.

More in [Triage](docs/TRIAGE.md) and [SynapCores setup](docs/SYNAPCORES.md).

## The dashboard

Open the `/report` address that `sentineld` prints. It shows sensors, sources,
rules that fired, blocks in force, feed status, AI verdicts with their
explanations, fleet health and the pending hardening plan. It refreshes every 15
seconds, and daily HTML and JSON snapshots are saved under `state_dir/reports`.

The dashboard listens on localhost only. To view it from another machine, use an
SSH tunnel ([Remote access](docs/REMOTE_ACCESS.md)). `/api/report` serves JSON,
`/metrics` operational counters and `/healthz` readiness.

```sh
sentinelctl report /path/audit.jsonl --output ./activity-report
sentinelctl verify-audit /path/audit.jsonl --expected-head SAVED_HEAD
```

See [Reports](docs/REPORTS.md).

## Detection

Sentinel reads trusted SSH, nginx and journald sources with bounded parsers. Each
finding adds to a per-source risk score that decays over time, so a slow attacker
builds up risk across many small events.

- **Authentication attacks:** fast and slow brute force with per-service
  thresholds (SSH, databases, SynapCores, HTTP, SMTP), credential stuffing across
  many usernames, a success that follows a run of failures, and password spraying
  of one username from many networks
- **Scanners:** distinct-path HTTP scans, exploit-path signatures, port scans and
  any contact with a decoy
- **Rotation:** IPv6 sources are tracked per /64, and many failing addresses from
  one /24 or /64 are correlated

By default, 5 failed SSH logins within 60 seconds earn a 10-minute block, and
repeat offenders get longer blocks. Every threshold is configurable:
[Detection policy](docs/DETECTOR_POLICY.md).

## Blocking

Run in dry-run until the decisions look right, then switch your profile to
`mode = "enforce"` and start the enforcer ([Install](docs/INSTALL.md)).

- Blocks expire on their own, and the kernel keeps the deadline even if a
  process stops.
- Your management and VPN addresses go on an allowlist and are never blocked.
- The detector runs without firewall rights. Only the small `sentinel-enforcer`
  touches the firewall, only in its own `sentineld` table, and only for single
  IPs requested by the detector's user.
- A global circuit breaker caps how many blocks can be issued.

## Hardening your server

First run proposes a lockdown plan: kernel network settings, SSH key-only login
and no root login (after you confirm your key works), and SSH file permission
fixes. Nothing changes until you approve the plan by its ID. Files are backed up
first, every change is validated before it takes effect, and the plan can be
rolled back.

```sh
sentinelctl lockdown show --plan /private/state/lockdown-plan.json
sudo sentinelctl lockdown apply --plan /private/state/lockdown-plan.json --approve PLAN_ID
sudo sentinelctl lockdown rollback --manifest BACKUP_MANIFEST --approve PLAN_ID
```

Details: [First run](docs/FIRST_RUN.md).

## Threat feeds

Spamhaus DROP (IPv4 and IPv6) and blocklist.de are on by default, and you can add
your own IP, CIDR or domain lists. Feeds are size-checked, cached, refreshed on
each publisher's schedule and can be pinned to a checksum or an Ed25519
signature. In enforce mode the privileged enforcer fetches kernel feeds itself,
so the detector can never choose bulk firewall entries.

```sh
sentinelctl feeds --config /path/config.toml --refresh
```

See [Threat feeds](docs/THREAT_FEEDS.md).

## Honeypots

Decoy HTTP services answer as `Apache/2.2.22 (Unix)` with legacy-style pages, and
generic TCP banner decoys cover other protocols you choose. They record who
probes them and what they try, and they never execute uploads, commands or
fetched URLs. Credentials, cookies and query strings are stripped before
anything is stored. Connection, byte and time limits keep the decoys light under
load ([Flood behaviour](docs/DDOS.md)).

## Fleet

Review the [Tier 1 pilot limits and migration steps](docs/PQC-TIER1-STATUS.md) before upgrading. The [operating guide](docs/TIER1-OPERATIONS.md) covers fleet evidence sharing, TLS remediation, offline verification and acceptance tests. Strict profiles require Linux volatile key storage and OpenSSL 3.5+ for provisioning.

Use [signed fleet policy](docs/PQC-POLICY.md) to stage and enforce role-specific TLS changes and inspect service attribution.

The [managed lifecycle guide](docs/FLEET-LIFECYCLE.md) covers automatic renewal, sealed credentials and rolling evidence retention.

Protect several servers together. One command creates certificates and profiles
for a hub and its hosts. Hosts report to the hub over mutual TLS, and
administrators publish signed, expiring block recommendations to the fleet.

```sh
sentinelctl fleet provision /dev/shm/fleet-pki --hosts edge-a,edge-b --hub-name hub.example.net --days 1
sentineld --config /dev/shm/fleet-pki/hub.toml
sentinelctl fleet status --config /dev/shm/fleet-pki/admin.toml
```

Each host appends only its own hash-chained records, and acting on a fleet
recommendation is opt-in per host. See [Fleet](docs/FLEET.md).

## Where Sentinel fits

Sentinel protects the host. Pair it with your provider's network protection or a
CDN for volumetric floods, and with your package manager's security updates for
patching.

## Build from source

Requires Rust 1.88 or newer.

```sh
cargo build --release --workspace --locked
cargo test --workspace --locked
```

Contributors: the validation suites are described in
[Validation](docs/VALIDATION.md) and the security review is in
[Security review](docs/SECURITY_REVIEW.md).

## Documentation

[Install](docs/INSTALL.md) ·
[First run](docs/FIRST_RUN.md) ·
[Deployment runbook](docs/DEPLOYMENT_RUNBOOK.md) ·
[Detection policy](docs/DETECTOR_POLICY.md) ·
[Reports](docs/REPORTS.md) ·
[Threat feeds](docs/THREAT_FEEDS.md) ·
[Triage](docs/TRIAGE.md) ·
[AI qualification](docs/AI_QUALIFICATION.md) ·
[SynapCores](docs/SYNAPCORES.md) ·
[Fleet](docs/FLEET.md) ·
[Remote access](docs/REMOTE_ACCESS.md) ·
[Flood behaviour](docs/DDOS.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Post-quantum inventory (v0.4.0)

[Read the v0.4.0 release notes](docs/RELEASE_NOTES_0.4.md).

The v0.4.0 packages include these programs. Run these read-only commands after
installing or building the CLI. Each prints JSON to standard output. No daemon
or network connection is needed.

```sh
cargo build --locked -p sentinelctl
target/debug/sentinelctl pqc standards
target/debug/sentinelctl pqc inventory --config /etc/ssh/sshd_config
target/debug/sentinelctl pqc assess --config /etc/nginx/nginx.conf
target/debug/sentinelctl pqc assess --algorithm ML-KEM-768 --algorithm ssh-ed25519
```

Repeat or combine `--config` and `--algorithm`. With no flags, inventory and
assessment read only `/etc/ssh/sshd_config`. Supply trusted regular files up to
256 KiB each, with at most 4096 declarations per file. Input errors exit nonzero.
A successful exit means the report was generated. Check each source's count
and the findings, including unknowns. An empty inventory returns `no_evidence`.

The parser reads single-line OpenSSH KexAlgorithms, HostKeyAlgorithms,
PubkeyAcceptedAlgorithms and CASignatureAlgorithms lists and Nginx
ssl_ecdh_curve lists. It skips removal lists and records file and line
for positive declarations. Supply included files explicitly. Defaults,
inheritance, conditions, overrides and negotiated sessions are unresolved.

The bundled registry links to NIST FIPS 203, 204 and 205. A parameter match
identifies a name only. For hybrids the standard refers only to the recognized
component. Review purpose mismatches, classical migration needs, hybrid profiles
and unknown identifiers separately. Reports do not establish implementation
correctness, module validation or FIPS compliance.

### Quantum readiness

```sh
target/debug/sentinelctl pqc inventory --discover
target/debug/sentinelctl pqc assess --discover
target/debug/sentinelctl pqc readiness
target/debug/sentinelctl pqc readiness --algorithm X25519MLKEM768 --algorithm X25519
```

Readiness defaults to discovery when no inputs are given. Add `--discover`
to combine discovery with explicit inputs. Discovery checks common files
under /etc for OpenSSH clients and servers, Nginx, Apache, OpenVPN and
OpenSSL, plus selected .conf directories. It recognizes Groups, Curves,
SignatureAlgorithms, ClientSignatureAlgorithms, Nginx ssl_conf_command,
Apache SSLOpenSSLConfCmd and OpenVPN tls-groups. It reads up to 128 entries
per directory, 64 candidate files and 8192 declarations. Missing defaults
are skipped. Inspect source statuses and discovery_truncated for incomplete
scans. Symlink files are unsupported. Explicit file errors stop the command.

The transport-v2 model scores the latest fleet exchange. Required hybrid
key exchange earns 100, observed optional hybrid earns 50 and classical earns
zero. Without a handshake the score is null. Declaration recognition measures
identifier coverage separately. Neither measure establishes host-wide security.

With discovery enabled, sentineld refreshes the dashboard at startup and
on the discovery rescan schedule. The Quantum readiness section and
`/api/report` under `components.pqc` show the latest local scan.
Only the first 32 findings are published, with unknown names masked.
Audit-only replay has no
live scan. Use the local CLI for the full inventory.

### Certificates, providers and runtime TLS

```sh
target/debug/sentinelctl pqc inventory --cert public-chain.pem --providers
target/debug/sentinelctl pqc assess --discover --cert server.der
target/debug/sentinelctl pqc cbom --discover > sentinel.cdx.json
target/debug/sentinelctl pqc cbom --discover --report reports/activity.json > fleet.cdx.json
```

Inventory, assessment and CBOM discovery check common system trust bundles
and the distribution's example certificate. The daemon also checks configured
fleet certificate and CA files when fleet and discovery are enabled.
Use repeated `--cert` arguments for other public chains, including fleet
files when exporting from the CLI. Each regular file may contain one DER
certificate or up to 512 PEM certificates within 2 MiB. Supply certificate-only
files. The inventory includes subject, issuer, SHA-256 fingerprint, validity
dates and public key and signature identifiers. Time validity alone says
nothing about trust, hostname verification or revocation. Trust anchors can
be present without any service using them.

Provider discovery runs `/usr/bin/openssl list -providers` with a clean
environment and a five-second timeout via /usr/bin/timeout on Linux.
Results describe that CLI process. Other applications can load different
providers. Review provider_unavailable and certificate_errors for gaps.

Strict hubs sign and persist pinned peer observations. The dashboard shows
negotiated groups and policy evidence under components.fleet_tls. Local probes
are opt-in. See the [Tier 1 guide](docs/PQC-TIER1-STATUS.md) for retention
limits, signed imports, probe configuration and remediation safeguards.

`pqc cbom` emits CycloneDX 1.6 JSON. Without inputs it enables discovery.
Add `--discover` explicitly when combining automatic inputs with files.
`--report` imports fleet TLS observations from a snapshot (16 MiB maximum).
Use `--report-public-key` to authenticate the snapshot before relying on it.
Keep exports private because they may contain local paths and certificate names.

### AWS-LC acknowledgments

This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit (http://www.openssl.org/).
This product includes cryptographic software written by Eric Young (eay@cryptsoft.com).
See the [AWS-LC FIPS notices](docs/AWS-LC-FIPS-LICENSE.txt) for redistribution terms.

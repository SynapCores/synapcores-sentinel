# SynapCores Sentinel

Rust security monitoring with deterministic detection, expiring nftables blocks,
validated threat feeds, automatic SynapCores triage, mutual-TLS fleet reporting,
passive honeypots, and a local activity dashboard.

Run `sentineld` with no configuration to discover the local environment, create a
private profile, select available sensors and loopback decoy ports, and prepare
an environment report and a concrete lockdown proposal. **First run is dry-run.
Host hardening requires approval of the displayed plan ID.**

## Start

This repository contains the source. Locally built binary and source archives
are stored under the ignored `dist/` directory; they are not included in a Git
checkout. Publishing binary assets as a GitHub release is a separate step.
The local 0.2.0 packages are `sentineld-0.2.0-linux-x86_64.tar.gz`,
`sentineld-0.2.0-linux-aarch64.tar.gz`, `sentineld-0.2.0-macos-arm64.tar.gz`, and
`sentineld-0.2.0-source.tar.gz`. Each archive has a matching `.sha256` file;
`dist/SHA256SUMS` lists all locally built archives.

The locally built release bundles contain ready-to-run binaries for Linux Intel/AMD
x86-64, Linux ARM64 and macOS Apple Silicon, matching the database's native CPU
coverage. Linux binaries use the Ubuntu 22.04/glibc 2.35 build baseline.
Each archive has a matching `.sha256` file, and its `BUILD-INFO.json` records
architecture, binary hashes, actual ABI requirements and validation coverage.
macOS Apple Silicon supports discovery, reports,
feeds, triage, fleet and decoys; kernel enforcement requires Linux. Source builds
need Rust 1.88 or newer and use the committed Cargo.lock.

```sh
# Example: Linux on an Intel/AMD x86-64 server.
sha256sum -c sentineld-0.2.0-linux-x86_64.tar.gz.sha256
tar -xzf sentineld-0.2.0-linux-x86_64.tar.gz
cd sentineld-0.2.0-linux-x86_64
./bin/sentineld
# For unattended discovery, leave the lockdown proposal pending:
./bin/sentineld --no-prompt
```

Use the matching ARM64 package on an ARM64 server. See [binary installation](docs/INSTALL.md)
and the complete [Linux deployment runbook](docs/DEPLOYMENT_RUNBOOK.md).
Source compilation is an optional developer path rather than a requirement for supported users.

The daemon prints its dashboard URL and generated configuration path. State
normally lives at `$XDG_STATE_HOME/sentineld` or `$HOME/.local/state/sentineld`.
Use `--state-dir /private/path` to choose another private directory, or
`--config /path/config.toml` to use an existing configuration. Explicit settings
are retained; auto-discovery fills an empty sensor list and adds management
addresses to the effective allowlist. Unknown/unreadable checks are reported.

First run also offers SynapCores and AI setup. Supply a private OpenAI API-key
file to start the managed database and GPT-6.2 Astra incident review, or leave
setup pending. For unattended AI setup use
`sentineld --no-prompt --ai-key-file /private/openai.key`; use `--without-ai` for
an explicit deterministic-only profile. Provider credentials and paid cloud
processing are explained before interactive setup. Model-driven blocking stays
off by default.

Read [first-run discovery and approval](docs/FIRST_RUN.md). The scan inspects the
local OS, distribution, kernel, container status, service/log availability,
listeners, management addresses, SSH configuration, firewall visibility and
selected kernel settings. It does not scan external networks or claim a complete
CVE assessment. Missing privileges are visible gaps, rather than successful
security checks.

## Activity reports

Open the printed loopback `/report` URL. `/api/report` exposes JSON, `/metrics`
exposes operational counters, and `/healthz` indicates process readiness.
Reports show sensor state/last activity, sources, rules, decisions, actual
firewall results, feed age, model queues, fleet health, discovery findings and
pending lockdown status. Dry-run and evidence loss are displayed explicitly.
The **AI analysis** section displays actual model verdicts, provider/model/method,
model-reported confidence, redacted explanations and separate policy/enforcement
outcomes. Configured, pending, unavailable and disabled states are explicit;
configuration or a queued request does not count as a completed AI analysis.

Current and daily HTML/JSON snapshots are written beneath `state_dir/reports`.
The dashboard refreshes every 15 seconds. Dynamic data is escaped; raw payloads,
passwords and model rationale are excluded. Host/Origin checks prevent browser
DNS rebinding. The endpoint remains loopback-only; use an authenticated tunnel
for remote administration.

```sh
sentinelctl report /path/audit.jsonl --output ./activity-report
sentinelctl mine /path/audit.jsonl
sentinelctl verify-audit /path/audit.jsonl --expected-head SAVED_HEAD
```

See [reporting](docs/REPORTS.md).

## Environment lockdown

First run prints exact proposed changes and asks for the exact approval phrase
when attached to an interactive terminal. Unattended runs save a pending plan.
No network service is shut down automatically. A reviewed plan can apply a
limited set of kernel network controls, SSH key-only/root-login restrictions
when their prerequisites are proved, and SSH configuration permission repairs.

```sh
sentinelctl scan --state-dir /private/state --operator-user operator
sentinelctl lockdown show --plan /private/state/lockdown-plan.json
sudo sentinelctl lockdown apply --plan /private/state/lockdown-plan.json --approve PLAN_ID
# SSH changes additionally require --operator-key-confirmed after testing access.
sudo sentinelctl lockdown rollback --manifest BACKUP_MANIFEST --approve PLAN_ID
```

Plans bind to the host, file contents/ownership/modes, the SSH configuration tree
and current kernel values. Stale plans, symlinks, arbitrary file contents and
unconfirmed SSH keys are rejected. Files are backed up in a root-owned directory,
validated before service activation, and restored if activation fails. Rollback
refuses to overwrite later operator changes. Read the exact limits and recovery
procedure in [FIRST_RUN.md](docs/FIRST_RUN.md).

## Threat intelligence

Automatic profiles enable Spamhaus DROP IPv4/IPv6 and blocklist.de. Configured
adapters support Spamhaus JSON, IP/CIDR text and domain text. Downloads have TLS,
size/population/prefix/age bounds, publisher-specific intervals, conditional
requests, last-known-good caches, optional pinned SHA-256 or Ed25519 signatures,
and atomic snapshots. Spamhaus attribution is retained in status/report data.

In dry-run, the detector fetches configured feeds and records proposed actions.
In enforce mode, **the privileged enforcer independently fetches kernel feeds
from root-owned configuration into a root-owned cache**. The daemon cannot
choose bulk firewall entries through IPC. The enforcer checks protected ranges,
address-space coverage, prefix width, count and lifetime limits, and atomically
updates only its own timed input/output sets. Domain/scoring feeds remain in the
detector. Timed overlap partitioning preserves more-specific expiry without
extending a broader range. Kernel feed deadlines survive process death.

```sh
sentinelctl feeds --config /path/config.toml
sentinelctl feeds --config /path/config.toml --refresh
```

Read [feed configuration and publisher limits](docs/THREAT_FEEDS.md), including
cooldown when moving from a recent dry-run fetch to privileged enforcement.
Feed or database outages do not put network calls on the deterministic path.

## Automatic model triage

The recommended first-run path configures the owned backend and a stronger cloud
model together:

```sh
sentineld --ai-key-file /private/openai.key
# Optional: use a previously verified portable SynapCores engine.
sentineld --ai-key-file /private/openai.key \
  --synapcores-bin /absolute/path/to/synapcores
```

The raw key file must be private (`0600` or stricter). The managed profile uses
OpenAI GPT-6.2 Astra, a pinned SynapCores 2.5.1-ce runtime and a private provider
compatibility adapter. It reviews flagged verified traffic asynchronously and
samples ordinary traffic; independent deterministic detection continues during
provider outages or quota exhaustion. The adapter currently caps usage at 100
requests per UTC day and 2048 generated tokens per request. These are not a
guarantee of a particular dollar charge or zero model errors.

An existing authenticated SynapCores installation can instead be configured
with its already available, qualified model:

```sh
sentinelctl setup --no-prompt --synapcores-url http://127.0.0.1:8080 \
  --token-file /private/synapcores.token --triage-model qwen2.5:7b
sentineld
```

The backend token file must be owner-only. The daemon never discovers or reads
another application's secrets. For an existing local-model engine, install its
model before use; the managed OpenAI profile needs no local model download.
Explicit-config runs can use backend flags as temporary overrides. See
[SynapCores configuration](docs/SYNAPCORES.md).

Selected verified observations enter a bounded, durable/coalesced queue.
SynapCores runs `AGENT_RUN`; an explicitly configured `GENERATE` SQL fallback can
classify with closed-schema grammar when an agent loop cannot complete. All
triage requests go through the engine SQL gateway; the managed profile adapts
legacy provider requests before calling OpenAI. Optional memory calls have their
own deadlines. Unavailable/invalid model results retry with backoff, then become
human-review items. Resolved results remain durable until their audit disposition
is fsynced. Model-driven actions are released only after that commit; a crash
between commit and dispatch can omit an action without replaying old evidence.
Incident IDs prevent reapplying old verdicts after retries, expiry or
restart; disposition capacity fails closed without evicting live identities.

Automatic classification/reporting is enabled when a backend is configured.
**Model-driven blocking is off by default** until the operator qualifies the
model and sets `triage.auto_block = true`. Allowed model actions still require
recent local TCP evidence, a malicious verdict with configured confidence, the
host allowlist/shared-source checks, a single IP, bounded TTL and the global
block circuit breaker. Subnet suggestions become review items. Models cannot
execute commands or lift blocks. A tiny model's self-reported confidence is not
proof of accuracy; the native test's quality limits are recorded explicitly.

Read [triage behavior and validation](docs/TRIAGE.md).

## Fleet

```sh
sentinelctl fleet provision ./fleet-pki --hosts edge-a,edge-b --hub-name hub.example.net --days 7
# Review the generated full hub.toml/admin.toml/host.toml profiles and deployment paths.
sentineld --config ./fleet-pki/hub.toml
sentinelctl fleet status --config ./fleet-pki/admin.toml
```

Provisioning creates a private CA, short-lived identities and reviewable profiles;
it installs no service. Each host receives only its own credential and public
trust material. The operator retains the CA and recommendation signing key.
Choose the hub's actual bind address and certificate SAN before deployment.

The hub authenticates certificate possession and explicit certificate pins.
Agent identities can append only their own verified hash-chain records and
heartbeats; administrator identities can read fleet activity and publish signed,
expiring single-IP recommendations. Durable per-host cursors replay through
outages/restarts without duplicates. Independent hub anchors expose host history
rollback. Two distinct host identities can form a configured recommendation
quorum. Cross-host automatic action is opt-in and additionally requires current
local TCP evidence plus the receiving host's full policy checks.

Optional TPM2 RSA-PSS signing uses a bounded external signing interface without
exporting a private PEM key. Its real TLS signing path has fixture coverage;
physical TPM/provider qualification must be performed on the deployment hardware.
Read [fleet trust, enrollment, rotation and limits](docs/FLEET.md).

## Honeypots and floods

HTTP decoys advertise `Apache/2.2.22 (Unix)` on all responses and present constant
legacy-style pages. The facade encourages probing while using bounded Rust
handlers. Generic TCP banner decoys remain available for explicitly configured
protocols. Decoys never execute uploads, commands, fetched URLs or attacker code.
Sensitive bodies, credentials, cookies, authorization and query strings are
removed; reports retain bounded route/scanner labels, peer IPs and behavior.

Connection, per-source, global admission, byte, header and deadline limits bound
application resources. Overload can close connections and discard counted
telemetry; it cannot promise an answer to every packet. **A host daemon cannot
withstand a DDoS that saturates its uplink.** Internet-facing deployments need
upstream network/CDN/scrubbing capacity. See [flood behavior and tests](docs/DDOS.md).

## Detection, evidence and deployment

Trusted local SSH/nginx and journald sources have bounded parsers; normalized
JSON logs cannot assert TCP verification. Default rules cover brute force,
stuffing, exploit paths, error scans, distinct-port observations and honeypot
activity. Five SSH failures within 60 seconds propose a 10-minute block, with
bounded repeat-offense escalation. Source state and circuit-breaker budgets are
capped. Database/model/fleet work never waits in the deterministic path.

Detection also correlates decaying source risk, slow authentication failures,
IPv6 address rotation and distributed password spraying. See the
[detector policy reference](docs/DETECTOR_POLICY.md) for defaults, configuration
and the sensor prerequisites for each rule.

`sentineld` runs without firewall capabilities. Linux `sentinel-enforcer` owns
only `table inet sentineld`, accepts typed single-IP requests from its configured
Unix peer UID, and independently enforces protections. Its configuration and
feed state must be root-owned. Network feed acquisition has a separate bounded
task, so it cannot stall block RPC handling. There is no remote unblock,
subnet-block or arbitrary-command protocol. Enforcer templates are in `deploy/`.

The fsynced, bounded local JSONL journal has a SHA-256 chain, a single-writer lock,
poisoned-write protection, and independent idempotent SynapCores/fleet outboxes.
The journal cap includes acknowledged history: archive deliberately before it
fills. Preserve a separately trusted head to detect suffix removal or full-chain
rewrites. Reports identify missing audit evidence. `rate_limit` remains an
advisory decision for protected services; honeypot admission limits are actual.
Automatic retention, additional service-specific sensors, XDP and uplink DDoS
absorption are separate capabilities.

## Validation and review

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
python3 scripts/validate.py --attempts 10000
python3 scripts/validate-onboarding.py
python3 scripts/validate-fleet.py
# Linux root, disposable isolated namespaces:
sudo bash scripts/linux-netns-validation.sh --skip-build
sudo python3 scripts/validate-linux-feeds.py
```

Native engine/model and flood procedures are linked from [VALIDATION.md](docs/VALIDATION.md).
Sanitized results live in `docs/*validation-results.json`. The requested security
review, concrete fixes/regressions, remaining limits and dependency checks are in
[SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md). Test results demonstrate their stated
scenarios, not unlimited traffic capacity, universal model accuracy or the
absence of every possible vulnerability.

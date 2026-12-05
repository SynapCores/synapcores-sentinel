# Validating sentineld 0.2

The managed SynapCores/OpenAI build has a separate
[December 5 AI qualification](AI_QUALIFICATION.md), including the frozen 40-case
classifier results, actual sensor-to-model/dashboard checks and a fractional
confidence audit-round-trip regression. Earlier v0.2 reports below remain
historical artifacts.

Validation has four layers: Rust security regressions, actual-process portable
workflows, the native SynapCores engine/model, and real Linux packet enforcement.
A dry-run decision alone does not establish that packets were dropped. A schema-
valid model response does not establish correct threat classification.

## Recorded v0.2 results

The frozen workspace passed 109 Rust tests and strict Clippy on macOS ARM64 and
Ubuntu 24.04.4 ARM64 (Linux 6.8), using Rust 1.97.1. Exact source and binary hashes
are recorded in [macOS build results](macos-build-validation-results.json) and
[Linux release results](linux-validation-results.json).

The optimized portable suite passed all six workflows, including the 10,084-event
lossless normal run, deliberately counted overload losses, mutual-TLS fleet
recovery, first-run/report checks, model policy/crash/full-disk behavior and the
1,000-client flood drill. See [consolidated results](release-complete-validation-results.json).
Actual Linux release binaries also passed IPv4/IPv6 drops, protected controls,
kernel TTL recovery after SIGKILL and signed-feed outage/cache/expiry tests.
The live engine and native model were tested separately, with the classification
quality limit below retained explicitly. The locked dependency review found zero
known RustSec vulnerabilities after remediation; see
[security results](security-validation-results.json).

## Repeat the portable suite

```sh
python3 scripts/validate-complete.py --rust-checks --output-dir ./validation
# Reuse already-built binaries:
python3 scripts/validate-complete.py --skip-build --bin-dir target/release --output-dir ./release-validation
```

The runner retains logs and JSON for every check and a consolidated summary.
Failures remain failures even if later checks pass. Native inference, public
publisher access and privileged Linux tests require explicit options; skipped
checks are named. No test targets a real account or external attack victim.

Equivalent Rust checks are:

```sh
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
```

Tests use ephemeral loopback/Unix sockets. An environment that prohibits those
operations has not passed the socket checks. The production firewall executable
requires Linux; macOS builds validate its parsing/authority/policy logic without
pretending to perform kernel enforcement.

## Portable actual-daemon workflows

| Harness | What it validates |
| --- | --- |
| `validate.py --attempts 10000` | Local SSH replay plus real HTTP login attempts; thresholds, protected addresses, spoofed forwarding headers, bounded malformed/slow input, secret redaction, complete event accounting, source mining, audit chain and tamper rejection. |
| `validate.py --attempts 10000 --queue-capacity 64` | Deliberate queue pressure with counted evidence loss and continued detection. Loss is expected and must remain visible. |
| `validate-onboarding.py` | Configuration-free discovery, private profile and pending approval plan, selected sensor activity, dashboard/JSON exports, CSP and attacker Host rejection. No lockdown is applied. |
| `validate-fleet.py` | Real hub and two agents with mutual TLS, certificate roles, exact record recovery through outages/restarts, independent anchors, signed recommendations and protected-source refusal. |
| `validate-triage-policy.py` | Actual daemon plus a mock authenticated SQL gateway; malicious/invalid/forged verdicts, confidence/TTL bounds, verified evidence, allowlists/shared sources, parameter binding, durable attempt budget, committed disposition and crash/replay behavior. This establishes policy plumbing, not model quality. |
| `validate-flood.py --connections 1000` | Apache identity on successful/error/HEAD responses, slow and oversized requests, source/global admission limits, independent-source availability, post-flood recovery, resource/counter bounds. |

All portable traffic stays on loopback. TEST-NET addresses in trusted replay files
are test data. Loopback remains protected, so portable tests cannot prove a real
firewall drop. The generic TCP banner decoy implements neither SSH transport nor
password authentication; HTTP decoys and trusted SSH log fixtures exercise their
respective paths.

Individual results are in `*validation-results.json`. The 1,000-client workload
is a fixed resource/recovery drill, not an Internet-scale requests-per-second or
bandwidth rating. Repeat it on representative hardware and configurations.

## Live SynapCores storage and native inference

Use previously obtained engine/model files; these scripts do not install or
automatically download models. They create isolated data, fresh credentials,
loopback listeners, disabled telemetry and stopped/cleaned temporary processes.

```sh
python3 scripts/validate-synapcores.py \
  --engine-bin /absolute/path/synapcores --bin-dir target/release \
  --output synapcores-results.json
cargo build --locked -p sentinel-triage --release --example live_triage
python3 scripts/validate-triage.py \
  --engine-bin /absolute/path/synapcores --model-store /private/model-data \
  --model-name qwen2.5:0.5b --bin-dir target/release \
  --output native-triage-results.json
```

The qualified engine is SynapCores 2.5.1-ce. The storage test exercises the actual
SQL adapter, bound values/idempotent inserts and outage/restart recovery. The
native test runs `AGENT_RUN` or the configured constrained `GENERATE` SQL fallback
and waits for the actual daemon's durable automatic disposition. See
[SYNAPCORES.md](SYNAPCORES.md) and [TRIAGE.md](TRIAGE.md).

**Classification quality remains unqualified.** In the native fixture, Qwen 0.5B
misclassified a synthetic scan as benign despite high self-reported confidence.
The result is preserved rather than rewritten as a successful security verdict.
Automatic model-driven blocking defaults off. Qualify the chosen model on a
representative labeled corpus before enabling it.

Live publisher acquisition was separately checked against Spamhaus and
blocklist.de. The sanitized feed result records populations, exclusions and
coverage. Respect publisher cooldowns; the normal suite uses local signed
fixtures rather than repeatedly downloading public lists.

## Real Linux packet, signed-feed and crash-expiry tests

Use a disposable Linux VM with nftables, iproute2, curl, Python 3 and root access.
The kernel must support network namespaces, veth and inet nftables chains. A
container without network-administration capabilities cannot pass this layer.

```sh
cargo build --workspace --locked
sudo bash scripts/linux-netns-validation.sh --skip-build --keep-artifacts
sudo python3 scripts/validate-linux-feeds.py --bin-dir target/debug \
  --output linux-feed-results.json
# Repeat with --bin-dir target/release for the delivered optimized binaries.
```

Both labs create uniquely named isolated namespaces, no host routes/addresses,
and no client uplink. Every test nft command runs inside the server namespace.
Cleanup removes only the lab's own processes/namespaces. The scripts use actual
benchmark/private client addresses and an independent HTTP health service.

The detector lab establishes IPv4 and IPv6 packet drops from both trusted SSH
replay and actual honeypot HTTP sessions. It checks protected host/gateway/control
sources, malformed privileged requests, rule packet counters, non-shortening
TTLs, then kills both Rust processes. Kernel entries must continue dropping
packets and later expire so traffic recovers without a daemon restart. The audit
chain must verify unchanged after the crash.

The feed lab uses a fresh Ed25519 publisher, trusted root configuration and the
actual independent enforcer acquisition. It verifies a feed-induced kernel drop,
protected/control traffic, raw bulk-IPC refusal, last-known-good cache recovery
with the publisher offline, unchanged absolute expiry, and packet recovery after
killing the enforcer and waiting for the kernel deadline. No supplied external
list can select arbitrary lab victim ranges through daemon IPC.

A separate disposable-VM exercise applied only the typed sysctl subset of a
reviewed plan, checked all changed interface/global values, then rolled them back
exactly. Its private backup/manifest and cleanup assertions are recorded in
`linux-lockdown-validation-results.json`. No SSH setting, route or host firewall
was modified by that exercise. Fixture tests cover refusal of stale, custom-SSH,
unsafe-path and unconfirmed-key plans. The user's macOS host was not hardened.

## Review and release acceptance

[SECURITY_REVIEW.md](SECURITY_REVIEW.md) records concrete findings, fixes,
regressions and remaining limits. `security-validation-results.json` records the
locked RustSec/cargo-deny review; no advisory ignores were added. Build metadata,
source/binary hashes and platform details accompany the release archives in
`dist/`. The earlier [0.2.0 release matrix](release-matrix/validation.json)
records historical Linux and macOS packages. The 0.3.0 launch prepares fresh
Linux x86-64 and ARM64 packages against Ubuntu 22.04/glibc 2.35. Use each new
archive's `BUILD-INFO.json` and its matching release validation receipt for
current source identity, binary hashes and execution coverage. ARM64 binaries
run natively in the isolated Linux VM; x86-64 release binaries run under QEMU.
Native x86-64 CI independently tests the source and the actual pinned managed
SynapCores runtime on Ubuntu 22.04. These checks do not establish a hardware
performance rating. Earlier ARM64/glibc 2.39 reports remain historical.

The real managed-engine check is explicit because it downloads the pinned
portable archive. It uses fake provider credentials and a local response stub,
checks authenticated TLS, SQL routing and durable-key reuse across restart,
and makes no paid inference requests:

```sh
SENTINEL_MANAGED_TEST_ENGINE=download-qualified cargo test --locked -p sentineld \
  qualified_engine_boot_and_restart_preserve_durable_application_key -- --ignored --nocapture
```

An absolute, already verified portable engine path can replace
`download-qualified`. Keep its complete sibling `lib/` directory. Both version
probing and startup scope Linux library loading to that validated private
directory, with ambient preload/search overrides excluded. The Linux child
regression and actual runtime check cover this release's loader fix.

Acceptance requires protected sources to remain unblocked, expected threshold
fixtures to act, bounded malformed-input resources, explicit loss accounting,
no submitted credentials in retained evidence, tamper detection, actual packet
drops and independent crash expiry. Keep results with the exact Cargo.lock,
source/binary hashes and kernel details. Maintain a separately trusted audit head
or fleet anchor to expose suffix removal and rollback.

Before production enforcement, review a dry-run with real operator, monitoring,
shared-NAT and customer traffic and configure management allowlists. Public
honeypots also require upstream capacity/filtering for volumetric DDoS; see
[DDOS.md](DDOS.md). These tests establish their stated scenarios, not universal
OS coverage, unlimited capacity or an absence of every undiscovered bug.

# Tier 1 defense pilot

[Requirements and exit criteria](SRD-PQC-Tier1-Defense.md) · [Fleet setup](FLEET.md) · [Operations and verification](TIER1-OPERATIONS.md)

Use an isolated Linux pilot. [Managed credentials and retention](FLEET-LIFECYCLE.md)
covers opt-in automatic leaf renewal, systemd credential sealing and bounded
signed rollover. Validate TPM or host-key access, SSH and boot restoration
on the deployment platform before enabling unattended operation. Unmanaged
profiles still require manual leaf renewal. All profiles require CA lifecycle
planning and independent archival for long-term evidence.

## Upgrade and key custody

Existing classical identities require an explicit migration profile before
starting the upgraded binaries. Review both client and hub configurations.
The strict defaults for a standard build are shown below.

```toml
[fleet.pqc]
version = 1
preferred_group = "X25519MLKEM768"
hybrid_required = true
compat_mode = false
```

Set `compat_mode = true` to permit classical authentication. Only set
`hybrid_required = false` alongside it when classical exchange is also
necessary. The hub reports classical exchanges as `pq_downgrade`. Legacy
provisioning via `--compat-mode` retains the hybrid requirement by default.
Review the effective profile with `sentinelctl pqc policy --config hub.toml`.
Use [signed policy distribution](PQC-POLICY.md) on enrolled daemons. Restore strict mode after
updating both ends and verifying a fresh handshake.

Strict provisioning uses OpenSSL 3.5+ and owner-only files on tmpfs or ramfs.
These keys are plaintext in memory and tmpfs can swap. Use a protected host
and account for swap and crash dumps. Managed profiles seal persistent keys with systemd-creds. The existing TPM RSA client path requires compatibility.
Keep the issuing key off agents. Preserve each node's evidence key separately
from its rotating TLS identity using an external protected credential store.
Restore the same evidence key to volatile storage before journal replay.
Pin public keys through an independent trusted channel. Generated profiles put
state under the provisioning directory. Set top-level `state_dir` to a private
persistent directory per node for evidence that must survive reboot.

## Measure a managed listener

Probes are opt-in and loopback-only. Run once or configure the discovery
schedule. Use the actual service CA and DNS name for TLS.

```sh
sentinelctl pqc probe --service sshd --protocol ssh --address 127.0.0.1:22
sentinelctl pqc probe --service nginx --protocol tls --address 127.0.0.1:8443 \
  --server-name localhost --ca /etc/sentinel/service-ca.pem --declaration /etc/nginx/nginx.conf
```

```toml
[discovery]
enabled = true
pqc_include_dirs = ["/etc/nginx/conf.d"]

[[discovery.pqc_listeners]]
service = "nginx"
protocol = "tls"
address = "127.0.0.1:8443"
server_name = "localhost"
ca = "/etc/sentinel/service-ca.pem"
declaration = "/etc/nginx/nginx.conf"
```

Inspect `components.pqc.listeners` and the dashboard. An SSH observation
stops before login and cannot authenticate the host. Conflict checks compare
identifiers in the associated file. Review inheritance and conditional rules
separately. Missing evidence remains unknown. The transport-v2 score concerns
the latest fleet KEX only. Check timestamps and each peer before drawing
conclusions about harvest-now-decrypt-later (HNDL) exposure.

## Review a reversible SSH change

Keep an independent console open. Use a disposable managed host and a
privileged operator for changes. Review the diff, eligibility and plan ID
first. Apply and rollback are separate explicit operations.

```sh
sentinelctl pqc remediate --dry-run --port 22
sentinelctl pqc remediate --apply --port 22 --approve "$PLAN_ID" --key "$EVIDENCE_KEY"
sentinelctl pqc rollback "$PLAN_ID" --key "$EVIDENCE_KEY"
```

This adds only an absent `/etc/ssh/sshd_config.d/00-sentinel-pqc.conf`
to prefer `mlkem768x25519-sha256`. Classical choices remain available.
The gate rechecks the plan, tests configuration, reloads and probes. Failed
verification triggers an attempt to restore and re-probe. Check service
health from the console if recovery fails. Preserve signed events in
`/var/lib/sentinel-pqc/<id>/`. No general service editing or automatic ban
is enabled.

## Verify evidence offline

Use the admin certificate for live JSON over mTLS at `GET /v1/fleet/pqc`.
The local loopback dashboard has a separate trust boundary. Keep it local.

```sh
umask 077
sentinelctl pqc fleet --config /dev/shm/fleet-pki/admin.toml
sentinelctl pqc attest verify activity.json --public-key hub.evidence.pub
sentinelctl pqc cbom --report activity.json --report-public-key hub.evidence.pub \
  --output fleet.cdx.json --signing-key "$EVIDENCE_KEY"
sentinelctl pqc attest verify fleet.cdx.json --public-key exporter.evidence.pub
```

Transfer exact files with their detached `.sig` sidecars. The exporter public
key must correspond to the signing key used above. Signed CBOM export requires
verification of imported reports. Unsigned input can still be inspected. A
valid signature authenticates bytes, leaving freshness, coverage and signer
trust to the assessor.

## Requirements review

| SRD items | Evidence delivered | Remaining work |
|---|---|---|
| TLS 1–3, ID 1 | AWS-LC rustls TLS 1.3, strict ML-DSA-65 mutual authentication, hybrid-only default, refusal telemetry | Qualify mixed vendor stacks and client-side exception reporting |
| ID 2, KMS 1 | Scheduled CSR renewal, hot reload, managed lifetime checks and systemd sealing | TPM and OS backend qualification, boot and multi-host SSH testing |
| DISC 1–4 | Linux process and listener ownership, configuration references, verified TLS handshake signatures, SSH negotiation, conflicts and scoring | Visibility across namespaces and attribution where permissions or dynamic configuration obscure the source |
| REM 1–4 | Approved SSH, Nginx and dedicated OpenSSL drop-ins, signed transaction records, re-probe, reversal by ID and interrupted transaction recovery | Site-specific systemd reload and restoration within one health interval |
| DET 1–3 | Certificate, listener, refusal, downgrade and handshake rate alerts, optional signed rate enforcement and ranked triage | Tune thresholds under representative workloads and qualify the selected model |
| ATT 1, EV 1 | Signed rolling journal, offline continuity checks, signed reports, CBOM and remediation records | Operators must preserve trusted keys, checkpoints and archives independently. Session keys alone cannot establish identity |
| CBOM 1, RPT 1 | CycloneDX 1.6, peer negotiation, opt-in service summaries, policy status, severity and HNDL exposure | Check scan coverage, staleness and omitted rows before assessment |
| POL 1, CLI 1, API 1 | Role-specific signed policy, acknowledgements, admin mTLS JSON, pinned exports and offline verification | Qualify rollout, recovery and signer replacement on the target fleet |

The standard build is non-FIPS. The optional `sentinel-crypto/fips` feature
selects the AWS-LC FIPS backend and defaults to `secp256r1MLKEM768`.
The provider check covers library configuration only. OpenSSL provisioning,
SSH, Ed25519 recommendation signing, external tools and the full application
are outside that check. No FIPS validation or CNSA 2.0 conformance is claimed.
Module certificate and platform applicability, hardware latency budgets,
availability, exhaustive compatibility and supply chain qualification remain
release gates. New groups require library support and policy mapping.

## Repeat acceptance checks

Run the [consolidated Linux checks](TIER1-OPERATIONS.md#acceptance-and-release-boundary)
on an isolated host. The combined fixture migrates temporary OpenSSL and
Nginx listeners and checks the live Nginx observation through an enrolled
agent, hub, signed fleet report and schema-validated CBOM. A separate fixture
tests OpenSSH migration and rollback. The three local daemons share a kernel.
Perform cross-host rollout and recovery trials before production use.

## Linux pilot results

The locked workspace suite passed 218 tests. Of four tests excluded by
default, the isolated SSH, TLS migration and handshake budget checks ran
separately and passed. The managed AI engine restart fixture requires a
qualified external engine and was excluded. Formatting and workspace
Clippy passed with warnings denied. The initial checks exposed a Rust
visibility error, an integration fixture binary path error and a partial
read in the handshake benchmark. Each affected check passed after correction.

| Check | Observation | Scope |
|---|---|---|
| Discovery | 156 ms | One Linux instance, including startup and signing |
| TLS 1.3 mutual authentication | Median 2.741 ms X25519 and 2.313 ms X25519MLKEM768 | 31 in-memory handshakes per group with ML-DSA-65. This sample supports no general speed comparison |
| Migration | Actual OpenSSH, OpenSSL and Nginx handshakes, hybrid re-probe and rollback | Temporary service processes on loopback. Production systemd units were untouched |
| Evidence | Hub and two agents, signed API export, journal continuity and signed CycloneDX 1.6 CBOM | Local schema validation and independent OpenSSL verification of CBOM bytes |
| Identity and compatibility | Live renewal of hub, administrator and both agents, rejected invalid updates and restart | In-memory test store. TPM sealing and boot restoration remain unverified |
| FIPS backend | Four sentinel-crypto tests passed with the FIPS feature | Provider smoke test only |

The release owner still needs the CI dependency audit, platform-specific
key custody checks, representative hardware measurements and a staged
multi-host availability exercise. Preserve the before and after observations
and independently pinned public keys with the deployment evidence.

See [production acceptance](TIER1-PRODUCTION.md) for deployment evidence and release gates.

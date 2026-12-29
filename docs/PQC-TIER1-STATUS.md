# Tier 1 defense pilot

[Requirements and exit criteria](SRD-PQC-Tier1-Defense.md) · [Fleet setup](FLEET.md)

Use an isolated Linux pilot. **Do not deploy this build unattended.** Two
conditions can interrupt the control plane.

* Strict provisioning issues one-day leaf identities. Renew manually, update
  the hub's DER pins and restart both ends before expiry. External issuance
  still needs lifetime controls. The issuing CA has a separate lifetime.
* Every accepted connection consumes signed journal space. Monitor
  `state_dir/fleet-hub/tls.jsonl`. At the smaller of 128 MiB and the configured
  fleet byte limit, new records that would exceed capacity fail and hub requests
  can fail closed. Stop the pilot before capacity, preserve the journal and its
  verification key, and verify the archive. Automatic rotation, uninterrupted
  rollover and an external checkpoint for detecting tail removal remain open.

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
Coordinate changes manually across the fleet. Restore strict mode after
updating both ends and verifying a fresh handshake.

Strict provisioning uses OpenSSL 3.5+ and owner-only files on tmpfs or ramfs.
These keys are plaintext in memory and tmpfs can swap. Use a protected host
and account for swap and crash dumps. Integrated TPM or OS sealing for ML-DSA
is outstanding. The existing TPM RSA client path requires compatibility.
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
| ID 2, KMS 1 | Short-lived provisioning and volatile key checks | Automatic rotation, sealed storage and external lifetime enforcement |
| DISC 1–4 | Include directories, explicit listeners, TLS and SSH observations, declaration comparison and separate scoring | Automatic service mapping, full signature and chain attribution across services |
| REM 1–4 | OpenSSH preference plan, signed operations, health checks and rollback | Additional services, privileged worker integration, interrupted transaction recovery and measured recovery deadline |
| DET 1–3 | Downgrade and refusal events, certificate validity and weak signature counts | Anomaly detection, policy-driven response and ranked AI triage |
| ATT 1, EV 1 | Signed chained handshake records with replay, signed configured snapshots and file exports | Rolling retention, independent checkpoints and universal signing including legacy paths and redirected stdout |
| CBOM 1, RPT 1 | CycloneDX 1.6 peer observations, policy and HNDL indicators | Complete per-host declaration and service conformance across the fleet |
| POL 1, CLI 1, API 1 | Versioned local policy, CLI operations, private file outputs and admin JSON | Distribution, role-specific policy and complete remote service inventory |

The standard build is non-FIPS. The optional `sentinel-crypto/fips` feature
selects the AWS-LC FIPS backend and defaults to `secp256r1MLKEM768`.
The provider check covers library configuration only. OpenSSL provisioning,
SSH, Ed25519 recommendation signing, external tools and the full application
are outside that check. No FIPS validation or CNSA 2.0 conformance is claimed.
Module certificate and platform applicability, hardware latency budgets,
availability, exhaustive compatibility and supply chain qualification remain
release gates. New groups require library support and policy mapping.

## Repeat acceptance checks

```sh
cargo test --workspace --locked
cargo test --locked -p sentinel-crypto --features fips
cargo build --locked -p sentineld -p sentinelctl
python3 scripts/validate-pqc.py --schema /path/to/bom-1.6.schema.json
python3 scripts/validate-fleet.py
cargo test --locked -p sentinel-enforce local_ssh_migration -- --ignored
```

The strict test runs three local daemons and verifies both peers and the
signed CBOM with OpenSSL. Schema validation needs Python jsonschema and the
CycloneDX 1.6 schema. The SSH fixture requires a suitable local OpenSSH server
and privileges. It changes a temporary server separately from the fleet test.
A combined three-host migration exercise remains outstanding.

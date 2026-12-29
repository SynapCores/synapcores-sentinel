# Fleet monitoring and shared decisions

Fleet mode uses a dedicated mutual-TLS hub and individually authenticated host
identities. A host's certificate must validate against the configured CA and its
DER SHA-256 fingerprint must be registered in the hub. The certificate mapping,
not a JSON field or a source address, determines which host can append evidence.

The hub can run in `sentineld` alongside its own sensors. Each agent continues
local detection, firewall enforcement, reporting and its native audit journal
when the hub is unavailable. An independent durable `fleet.cursor` replays the
same journal without altering the SynapCores cursor.

See [signed fleet policy and service evidence](PQC-POLICY.md) for optional policy enrollment, audit mode and staged group changes.

## Create a private fleet

Read the [Tier 1 pilot limits](PQC-TIER1-STATUS.md) before upgrading.
Strict mode needs Linux tmpfs or ramfs for keys and OpenSSL 3.5+ at
`/usr/bin/openssl` for provisioning. Use this example for a disposable pilot.

```sh
sentinelctl fleet provision /dev/shm/fleet-pki --hosts web-a,web-b --hub-name fleet.example.internal --days 1
```

This creates a **new mode-0700 directory**, a private CA, short-lived client and
server certificates, pinned peer registrations, a recommendation signing seed,
and reviewable `hub.toml`, `admin.toml`, `web-a.toml`, and `web-b.toml` profiles.
It installs nothing and starts no listener. The provisioning program invokes a
fixed absolute OpenSSL executable with a clean environment and a three-second
per-command deadline; existing destinations are refused.

Keep `ca.key.pem` on the issuing/operator machine. Keep
`recommendations.key` on the hub/operator only. An agent receives **only**
`ca.pem`, its own certificate/private key and evidence signing key, the pinned recommendation public key,
and its reviewed daemon configuration. Never copy the entire PKI directory to
an agent. The private keys and profiles are owner-only files.

The generated hub listener and URL default to loopback. On the hub, choose an
explicit fleet interface, for example `bind = "10.0.0.10:9791"`. On agents,
set `hub_url = "https://fleet.example.internal:9791"` and update paths to the
files on that host. The server certificate must contain that DNS name or IP in
its SAN. The provisioning command automatically includes loopback SANs for
isolated validation and the supplied `--hub-name` values for deployment.

Run the reviewed hub and agent profiles:

```sh
sentineld --config /dev/shm/fleet-pki/hub.toml
sentineld --config /etc/sentineld/web-a.toml
sentinelctl fleet status --config /dev/shm/fleet-pki/admin.toml
```

No unauthenticated fleet HTTP endpoint exists. Remote status/activity requires
an administrator certificate. The host's existing loopback report endpoint also
includes fleet status for local operators.

## Certificate roles and renewal

For automatic one-day leaf renewal and hot reload, follow the
[managed lifecycle guide](FLEET-LIFECYCLE.md). It also covers sealed storage,
pin updates, emergency revocation and signed evidence rollover. The remaining
manual renewal instructions apply to unmanaged profiles.

- **Agent certificate:** append only to its registered host's chain, submit its
  matching heartbeat, and read signed recommendations. It cannot query another
  host's activity, publish recommendations, change configuration, or unblock.
- **Administrator certificate:** read bounded fleet status/recent activity and
  publish already-signed single-IP recommendations. It cannot forge a host's
  chain through the agent ingestion route.
- **Unregistered, foreign-CA, absent or expired certificates:** rejected. Server
  name and certificate validity are checked by the client; redirects and
  environment proxy settings are disabled.

Strict leaf certificates last one day. Legacy provisioning with `--compat-mode` allows 1–30 days. Renew through the operator CA, update the
registered certificate fingerprint, and restart the hub/agent to activate the
new identity. Removing a pin and restarting revokes that identity immediately
for new connections. The hub closes each HTTP connection after one request;
there is no indefinite authenticated connection surviving a pin update.
Managed renewal uses a separate authenticated SSH channel.

## Durable evidence and remote anchors

The hub verifies each original `AuditEntry` hash, previous hash and sequence
before writing it. It fsyncs the unchanged host journal and its compact hash
index before acknowledging. Retries are idempotent only when the existing
sequence has the same hash; conflicting duplicates, gaps and modified evidence
are refused. A fixed-size disk hash index prevents old duplicate requests from
repeatedly scanning the entire history. It is rebuilt from the verified native
journal on startup.

A heartbeat must match the hub's durable sequence/head for that authenticated
host. The hub records the anchor in its own chained, fsynced audit journal and
reports the server's last-seen time. This is an off-host anchor relative to an
agent; compromising the agent cannot silently rewrite evidence already kept by
the hub. Protect and back up the hub separately. Compromise of both agent and
hub is outside that trust boundary.

Host count, records per host, request size, global disk use, active
recommendations, connections and deadlines are capped. Partial journals are
rejected on restart; data is preserved for explicit recovery. Disk exhaustion
refuses new remote records while the host's local detection continues. The hub
is not an unlimited archive: monitor capacity and preserve chain continuity
when planning retention. Agent synchronization errors and pending-batch counts
appear in reports. The local shutdown record may be replicated on the next
startup because shutdown stops networking before the final durable write.

## Shared block recommendations

Recommendations are typed single-IP documents signed with Ed25519. They contain
an issue time, expiry, TTL, reason, ID and evidence-host list. Unknown fields,
CIDRs, invalid signatures, future or expired recommendations, and TTLs exceeding
24 hours are rejected. Identical recommendation IDs are idempotent; conflicting
reuse is refused.

Two options are available:

1. An administrator explicitly publishes a signed recommendation:

   ```sh
   sentinelctl fleet recommend 192.0.2.44 --config /dev/shm/fleet-pki/admin.toml --ttl-secs 600 --reason 'Confirmed attack in reviewed evidence'
   ```

2. With `allow_auto_block = true` on the hub and a configured signing key, the
   hub may sign a five-minute recommendation after **two distinct authenticated
   hosts** independently report a deterministic score of at least 100 for the
   same address. One compromised host supplies only one vote. The vote cache
   expires after ten minutes and has a hard entry cap.

Agents default to recording recommendations without automatic blocking.
Enabling `allow_auto_block = true` on an agent still requires a **recent local
verified TCP observation for the same source**. A remote `verified_src` claim is
never sufficient. The agent's normal allowlist, shared-source protection,
source cap, block-rate circuit breaker, dry-run mode and TTL cap all apply. An
existing block cannot be shortened through this protocol. No recommendation
can execute a command, remove a block, or change a firewall rule.

Multiple compromised reporting hosts can fabricate their own observations;
quorum is a bounded trust policy, not independent proof of an attack. Keep
management and known shared egress addresses in each host's file allowlist.

## Optional non-exporting TPM2 identity

Set these fields on an agent after provisioning a matching RSA client
certificate for an **unrestricted, fixed-TPM/fixed-parent RSA-PSS signing object**:

```toml
[fleet]
key_provider = "tpm2"
tpm2_sign_path = "/usr/bin/tpm2_sign"
tpm2_key_context = "/var/lib/sentineld/tpm/identity.ctx"
# key_file is omitted. ca_file, cert_file, hub_url and host_id remain required.
```

The custom rustls signer supplies only the bounded TLS CertificateVerify message
to the fixed executable. It requests RSA-PSS with SHA-256 and plain signature
output. The context must be an absolute owner-only regular file; the executable
must be absolute, executable, owned by root or the context owner, and not
writable by group/other. Each operation has a three-second deadline, a 16-KiB
message limit and a 1,024-byte signature cap. The subprocess receives a clean
environment and private temporary files; no PEM identity key is loaded or
exported by this path. Restricted signing objects requiring a validation ticket
are not supported by this adapter. Key authorization/session policy must be
configured outside the daemon for the particular TPM deployment.

The software path has been cryptographically tested through **real mutual TLS**
using an external RSA-PSS signer fixture, including a hung-tool deadline and
unsafe-executable rejection. No physical TPM was available during development;
actual TPM object creation, non-exportability attributes, authorization policy,
TCTI/device access and renewal must be qualified on the intended hardware. The
fixture is not evidence that physical hardware was tested. See the official
[tpm2_sign contract](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_sign.1/)
and [rustls signing interface](https://docs.rs/rustls/latest/rustls/sign/trait.Signer.html).

## End-to-end validation

```sh
cargo test -p sentinel-fleet --all-targets --locked
python3 scripts/validate-fleet.py --bin-dir target/debug --output fleet-validation-results.json
```

Tests use temporary CA material, loopback listeners, two independent daemon
agents and a hub. They exercise role isolation, forged host IDs, foreign and
expired certificates, unchanged hash chains, conflicting duplicates, quorum,
signatures, offline replay, daemon restart, remote anchors, local policy gates,
and the external-signer cryptographic path. Every service and temporary secret
is removed afterward. No external attack target is contacted.

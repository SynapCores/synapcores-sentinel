# Signed fleet policy and service evidence

This opt-in feature distributes TLS policy to enrolled Sentinel daemons.
Use [the fleet lifecycle guide](FLEET-LIFECYCLE.md) for credentials. Keep
a separate administrator profile with a supported hybrid group available
throughout a rollout. Disabling a group's last compatible listener can
strand peers that still need the policy channel.

## Sign on the operator machine

Use an independent ML-DSA-65 policy key. Keep the private key off the hub
and agents, preserve it in protected storage and distribute its public hex
through a trusted enrollment channel. The example creates a new key once
on a private, volatile filesystem. Disable swap and protect crash dumps.

```sh
umask 077
mkdir -m 700 /dev/shm/sentinel-policy
sentinelctl pqc attest generate /dev/shm/sentinel-policy/operator.der > operator.pub
```

Start with an audit document in `policy.json`. Use a unique fleet domain.
The following target accepts both hybrid groups on the hub and requests
the P-256 hybrid on agents. The local TLS configuration remains active in
audit mode.

```json
{
  "schema": "sentinel-fleet-policy-v1",
  "domain": "example-production",
  "revision": 1,
  "mode": "audit",
  "hub": {
    "version": 1,
    "preferred_group": "secp256r1MLKEM768",
    "allow_alternate_hybrid": true,
    "compat_mode": false,
    "hybrid_required": true
  },
  "agent": {
    "version": 1,
    "preferred_group": "secp256r1MLKEM768",
    "allow_alternate_hybrid": false,
    "compat_mode": false,
    "hybrid_required": true
  }
}
```

```sh
sentinelctl pqc attest sign policy.json --key /dev/shm/sentinel-policy/operator.der
sentinelctl pqc attest verify policy.json --public-key operator.pub
```

Sign each revision in a fresh staging directory. Signatures cover the exact
bytes, including whitespace. Install the JSON and its `.sig` sidecar on the
hub. Make these files and the independently pinned public key readable by
the service and writable only by the deployment administrator. Keep the
JSON at or below 16 KiB. A partially installed pair fails verification.

## Enable distribution

Add the following table to each daemon's TOML and restart it for initial
enrollment. Use the same domain and pinned public key for every member.
Include the final line **only on the hub**. Administrative CLI profiles
continue using their local TLS settings.

```toml
[fleet.policy_sync]
domain = "example-production"
public_key = "/etc/sentineld/operator.pub"
min_revision = 1
source = "/etc/sentineld/policy.json"
```

Inspect configuration and live observations with the appropriate profile.
Access to local state may require the daemon account.

```sh
sentinelctl pqc policy --config /etc/sentineld/config.toml
sentinelctl pqc fleet --config admin.toml
```

The hub checks for updates every two seconds. Agents poll over pinned mTLS
on their first sync and subsequently at sync cycles after a 15-second
interval. The hub serves the signed bytes through the agent-only POST
route at `/v1/fleet/policy`. Agents independently verify the document,
build a candidate TLS client and contact the same hub over the proposed
connection before committing it. The authenticated GET route returns
policy status. No remotely supplied paths, shell commands or firewall
actions are accepted.

* The local profile sets a security floor. A signed update cannot enable
  compatibility on a strict node or turn off a hybrid requirement already
  in force. Compatibility still requires explicit local authorization.
  Both role policies must have a common supported hybrid group.
* The standard build supports X25519MLKEM768 and secp256r1MLKEM768.
  `allow_alternate_hybrid` adds the other group. Backend validation still
  applies, including FIPS build restrictions. Test the proposed profile on
  each backend before distribution.
* Agents with no verified revision defer telemetry until initial sync.
  Unreachable or rejected updates can delay synchronization. The local
  audit journal remains available for replay. An invalid live hub update
  preserves the last verified policy. Protect persistent `state_dir` and
  its `fleet-policy.json` cache. Invalid cached signatures fail startup.
* Nodes reject lower revisions, different content at the same revision,
  other domains and attempts to replace enforcement with audit mode.
  Recovery requires a higher signed revision that preserves the security
  floor. A local administrator can replace or remove state. Set an
  appropriate minimum revision when enrolling or rebuilding hosts.
  The implementation has no remote freshness oracle or revocation service.

## Move to enforcement

1. Review `components.fleet_tls.peers` in the admin report. Compare
   `policy_revision` with `agent_revision` for each agent. The latter is
   the agent's acknowledgement. The hub independently records the actual
   `group` and `target_kex_match` for that handshake. A match covers KEX
   only. Acknowledgements refresh after restart.
2. Change the example to revision 2 and mode `enforce`. Sign the new bytes
   and publish both files. Keep the bootstrap group on the hub during the
   transition. A peer using an out-of-policy group may retrieve the policy
   over an otherwise valid, pinned connection. The hub denies ordinary
   requests on that connection and sets `policy_restricted`.
3. Confirm fresh matching handshakes, acknowledgements and ongoing telemetry
   from all agents. Update administrative profiles, offline hosts and newly
   provisioned clients before removing the old group with a higher revision.
   Retirement is an operator decision. The hub does not wait for a quorum.

## Discover and attribute local cryptography

```sh
sentinelctl pqc inventory --discover
sentinelctl pqc assess --discover --include-dir /etc/nginx/conf.d
sentinelctl pqc cbom --discover --cert /etc/example/chain.pem
```

With discovery enabled, the daemon refreshes the Quantum readiness dashboard
and `components.pqc` on the discovery schedule. Linux discovery matches
known executable names or weaker process-name hints with TCP listening
socket inodes in the local network namespace. It records PID, listener
addresses and recognized mapped library families. The scanner reads no
process command lines or environment variables. It makes no connections.
[Explicit local probes](PQC-TIER1-STATUS.md#measure-a-managed-listener)
supply negotiated groups, listener PID candidates and TLS certificate
fingerprints. The dashboard report links observed leaf fingerprints to
matching inventoried files when available.

The scanner recognizes OpenSSH, Nginx, Apache, OpenVPN, Sentinel, HAProxy,
Caddy, Envoy, stunnel, PostgreSQL, MySQL/MariaDB and Redis processes.
It bounds each pass to 4096 directory entries, 64 recognized processes,
512 descriptors and 16 listening addresses per process, with a 650 ms
cooperative scan budget. Check `services.partial`, `inaccessible` and
`truncated`. Process visibility, PID reuse, containers, socket sharing and
statically linked executables can limit attribution.

Declaration rows identify a service hint by path or directive family.
Literal certificate directives include file and line references. The
scanner never opens an arbitrary file just because a declaration names it.
Supply trusted certificate files explicitly to link matching paths in the
CBOM. Mapped libraries and declared algorithms earn no readiness credit.
Treat process names and inferred configuration ownership as hints. The
agent's detailed process inventory stays local.

## Reproduce the checks

```sh
cargo build --locked -p sentineld -p sentinelctl
cargo test --workspace --locked
python3 scripts/validate-policy.py
```

The Linux fixture uses OpenSSL 3.5+, loopback sockets, visible procfs and
temporary credentials. It starts one hub and two agents, verifies live
listener attribution, switches groups, tests rejection and restarts with
the cached policy.

Agents can explicitly enable `fleet.share_pqc` to send a bounded summary.
See the [operating guide](TIER1-OPERATIONS.md) for shared fields, signed
handshake limits, alert handling and independent verification.

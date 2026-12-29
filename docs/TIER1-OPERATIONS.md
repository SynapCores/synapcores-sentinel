# Tier 1 operating guide

Use this with [fleet enrollment](FLEET.md), [credential renewal](FLEET-LIFECYCLE.md)
and [signed policy deployment](PQC-POLICY.md). An isolated Linux exercise does
not qualify a deployment. Keep a separate management console and test on
each supported service version before approving changes.

## Share bounded service evidence

Discovery remains local unless an agent explicitly enables sharing. Merge these
settings into the corresponding existing TOML tables on an enrolled agent.

```toml
[fleet]
share_pqc = true

[discovery]
enabled = true
rescan_secs = 900

[[discovery.pqc_listeners]]
service = "nginx"
protocol = "tls"
address = "127.0.0.1:8443"
server_name = "example.internal"
ca = "/etc/sentineld/web-ca.pem"
declaration = "/etc/nginx/nginx.conf"
```

Agents send a bounded summary through the existing audit stream. The journal
may also be exported through the host's configured audit integrations.
Review that destination before enabling sharing. The summary contains the
scan time, coverage flag, counts, service names, ports, protocols, groups,
leaf fingerprints and conflicts. It excludes raw configurations and paths.
TLS probes retain the negotiated handshake signature scheme only after
WebPKI verification. The issuer's signature on a certificate is separate.
SSH probes stop before authentication.

The hub attributes rows to the pinned agent identity, rebuilds them on journal
replay, and adds independent fleet handshake evidence. Inspect
`components.fleet_posture.hosts` in the admin response or the dashboard.
Agent-reported observations depend on the integrity of that agent. Look for
`omitted`, missing scans, incomplete coverage and timestamps. Evidence older
than one hour is marked stale. An exposure finding can remain visible even
when stale. An unknown result does not clear an exposure.

## Responses and triage

Weak signatures, validity problems, legacy negotiations, unconfirmed hybrid
exchange, mismatches and failed probes enter the local alert stream. The hub
also reports refusals, downgrades, restricted sessions and unusually high
handshake counts. The default burst threshold is 240 authenticated connections
per peer per UTC minute. A busy legitimate agent can exceed this limit.

For optional rate enforcement, set top-level `max_handshakes_per_minute`
in a higher signed fleet policy revision (60 through 100000). Use audit mode
first on a new rollout. Only an explicit threshold in enforce mode restricts
over-budget agent connections to policy retrieval until the next minute.
Administrators remain available. This gate applies after authentication.
It does not prevent unauthenticated handshake load or create IP bans.
The existing signed KEX policy remains independent.

With AI triage enabled, Sentinel queues bounded posture incidents with no
source IP. Model classification is advisory. Operator explanations and
ranked steps come from the reviewed guidance for each finding. The daemon
retains the guidance when inference is unavailable. A model cannot assign
a block target or invent remediation instructions for these events.

## Prepare a reversible TLS change

Both profiles require a root-owned, non-writable-by-others trust file,
trusted configuration and empty dedicated include directory. Use a direct
IPv4 loopback listener owned by the service main PID. A proxy, socket
activation or multiple owners may prevent qualification. Use an independent
root console for the privileged CLI. The daemon never acquires general
permission to edit service configuration.

* For Nginx, add exactly one line `include /etc/nginx/sentinel-pqc.d/*.conf;`
  to the intended TLS context in `/etc/nginx/nginx.conf`. Check inheritance,
  default virtual hosts and existing protocol directives. Create the
  directory first. The managed file requests TLS 1.3 and the
  X25519MLKEM768 group. Nginx validates configuration before reload.
* For a dedicated OpenSSL consumer, configure `sentinel-tls.service` with
  `Environment=OPENSSL_CONF=/etc/ssl/sentinel/openssl.cnf`. The unit must
  support reload and reread its TLS configuration. Add the single line
  `.include /etc/ssl/sentinel/groups.d` inside the active system-default
  SSL configuration section of that file. Create the directory first.
  The profile sets MinProtocol and Groups only for this consumer.
  Never redirect the system-wide OpenSSL configuration to this directory.

Check the impact on all clients. Older clients can lose access. Run the
following with the same options for review and application. Replace nginx
with openssl for the dedicated unit.

```sh
sentinelctl pqc remediate --service nginx --port 8443 --server-name example.internal --ca /etc/sentineld/web-ca.pem --dry-run
sentinelctl pqc remediate --service nginx --port 8443 --server-name example.internal --ca /etc/sentineld/web-ca.pem --apply --approve "$PLAN_ID" --key "$EVIDENCE_KEY"
sentinelctl pqc rollback "$PLAN_ID" --key "$EVIDENCE_KEY"
```

Review the exact diff and eligibility first. The CLI binds approval to the
listener, trust bundle and service/configuration preimage. It records a
signed preparation, installs a new drop-in without clobbering existing
files, reloads and requires a verified TLS 1.3 hybrid handshake. A failed
health check triggers removal of the exact managed bytes and a recovery
probe. Operator edits require manual review. Check application-level health
and other virtual hosts separately.

After interruption, inspect `/var/lib/sentinel-pqc/<id>`. Run
`sentinelctl pqc recover --key "$EVIDENCE_KEY"` to reverse unfinished
transactions signed by that operator. It skips committed and already reversed
transactions. Verify `prepared`, `applied` and `rolled-back` files with
`sentinelctl pqc attest record FILE --public-key operator.pub`.
Preserve the state directory and the public verification keys.

## Collect evidence independently

Pin the hub public key through enrollment. Retain the bytes and signature
together in independent storage. The live fleet query uses the administrator
identity. Exporting the verified response retains the hub's original signature.

```sh
umask 077
sentinelctl pqc fleet --config admin.toml --public-key hub.evidence.pub --output observed.json
sentinelctl pqc attest verify observed.json --public-key hub.evidence.pub
sentinelctl pqc cbom --report observed.json --report-public-key hub.evidence.pub --output fleet.cdx.json --signing-key "$EVIDENCE_KEY"
sentinelctl pqc attest verify fleet.cdx.json --public-key exporter.pub
sentinelctl pqc attest journal tls.jsonl --public-key hub.evidence.pub
sentinelctl pqc attest journal next.jsonl --public-key hub.evidence.pub --previous "$SAVED_HEAD"
```

Use a consistent copy of the journal. The independent collector saves the
verified head off-host before accepting another copy. Missing previous heads
can indicate truncation, replacement or a collection interval longer than
retention. Preserve archives and increase collection frequency for busy
fleets. A checkpoint stored beside the journal offers no independent trust.

Use `sentinelctl report AUDIT --output DIR --signing-key KEY` for offline
activity reports. File exports use exact byte signatures. JSON discovery
output and CBOM stdout can also use `--signing-key` without `--output`.
Verify these with `sentinelctl pqc attest inline FILE --public-key KEYFILE`.
The inline signature covers compact serialized JSON before insertion of
the signature field or final CycloneDX metadata property. Use the CLI to
avoid serializer differences. Without a provisioned key these outputs
use ephemeral keys. They cannot establish trusted provenance. A local
interactive HTML view is a rendering of state. Archive the signed HTML
file for an assessor.

## Acceptance and release boundary

```sh
python3 scripts/validate-tier1.py --schema /path/to/bom-1.6.schema.json --nginx /usr/sbin/nginx
```

Use Linux with visible procfs, loopback networking, OpenSSL 3.5+, modern
OpenSSH client/server, Nginx, Python jsonschema, CMake, Go and the pinned
Rust dependencies. The optional `--offline` switch uses the Cargo cache.
The fixture uses process-local servers and temporary files. It exercises
the drop-in transaction and actual negotiations without privileged systemd
reloads. The latency check compares medians over 31 full in-memory mutual
TLS handshakes using identical ML-DSA identities and no session resumption.
Measure representative fleet hardware, certificate renewal under load and
recovery time against the site's health interval separately.

The default build uses non-FIPS AWS-LC. The optional FIPS feature checks
the AWS-LC cryptographic provider. The executable, external tools, service
configuration, OS credential handling and model are outside that check.
No module certificate or deployment-specific validated boundary has been
established. The default ML-KEM-768 hybrid and ML-DSA-65 profile also does
not meet the CNSA 2.0 ML-KEM-1024 and ML-DSA-87 parameter requirements.
Do not present these results as federal certification. Retain the locked
build and CI dependency checks for every release.

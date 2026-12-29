# Managed fleet credentials and evidence

This opt-in Linux deployment covers Tier 1 requirements FR-ID-2, FR-KMS-1
and FR-ATT-1. Leave the existing pilot profiles unchanged until each host
passes its credential and restart tests. No installer enables these units.

## Trust and prerequisites

Use separate machines for the issuer, hub, administrator and each agent.
The helper manages one identity per machine. Keep the issuer separate from
the administrator. Only the issuer needs the CA private key. Protect the
issuer's SSH access as a fleet-wide security boundary.

* Use Python 3.11+, OpenSSL 3.5+, systemd-creds with host and TPM2 support,
  a root-owned installation and the existing sentineld service account on
  daemon hosts. Keep clocks synchronized and allow SSH from the issuer.
* Disable swap and hibernation before provisioning. The helper refuses active
  swap, disables its core dumps and requires tmpfs or ramfs for working files.
  Protect daemon memory and disable system crash dumps. Keep swap disabled
  throughout operation.
* On systems exposing a TPM, sealing uses systemd's host secret plus TPM2.
  A TPM failure aborts sealing. Without a TPM the helper uses systemd's host
  credential key. The host secret lives on the same host as the ciphertext.
  Protect that volume with disk encryption. A privileged attacker on a
  running machine can access the unsealed keys.
* Keys are sealed at rest. ML-DSA signing runs in software. Plan recovery
  before TPM reset, hardware replacement, host-secret loss or boot-policy
  changes. Keep independently protected backups of the CA and evidence keys
  and pin verification keys outside the host. A new evidence key cannot
  authenticate a journal signed by the previous one.
* Test on a disposable target before enabling a timer. The repository test
  substitutes a memory store and local calls for systemd credentials and SSH
  by default. Real TPM, host-secret, boot and SSH qualification remain open.

## Bootstrap

Install the helper on all machines as root from the repository.

```sh
install -D -m 0755 scripts/sentinel_lifecycle.py /usr/local/libexec/sentinel-lifecycle
```

Start with [strict provisioning](FLEET.md). Use a private mode-0700 staging
directory on volatile storage on each destination. Transfer only that
machine's files through an authenticated private channel, each mode 0600
and owned by root. Keep public evidence keys separately for verification.

| Machine | Name | Staged files in addition to ca.pem |
|---|---|---|
| Issuer | ca | ca.key.pem |
| Hub | hub | hub.key.pem, hub.cert.pem, hub.evidence.der, recommendations.key, hub.fleet.json |
| Administrator | admin | admin.key.pem, admin.cert.pem, admin.evidence.der, recommendations.key |
| Agent | web-a | web-a.key.pem, web-a.cert.pem, web-a.evidence.der |

Run once per machine using its own name. The example enrolls web-a.

```sh
/usr/local/libexec/sentinel-lifecycle bootstrap web-a /dev/shm/staging
```

The helper checks the sealed round trip before publishing the bundle in
`/var/lib/sentinel-credentials/keys.cred`. Enrollment refuses to overwrite an
existing bundle. Remove volatile staging copies after verifying recovery.
Keep private keys out of persistent configuration and shell arguments.

## Configure each daemon

Update the existing generated TOML. Retain its host ID, role, CA trust,
registered peers, endpoints, public recommendation key and strict PQ policy.
Choose a persistent private top-level `state_dir`. Merge these entries into
the existing fleet table. The final two entries apply only to the hub.

```toml
[fleet]
reload_identity = true
key_provider = "file"
ca_file = "/run/sentinel-fleet/ca.pem"
cert_file = "/run/sentinel-fleet/tls.cert.pem"
key_file = "/run/sentinel-fleet/tls.key.pem"
evidence_key = "/run/sentinel-fleet/evidence.der"
rotation_pins_file = "/run/sentinel-fleet/pins.json"
signing_key_file = "/run/sentinel-fleet/recommendations.key"
```

Install the restore dependency on hub and agent hosts before starting the
daemon. Keep a separate recovery console during migration.

```sh
install -m 0644 deploy/sentinel-credentials.service /etc/systemd/system/
install -D -m 0644 deploy/sentineld-credentials.conf /etc/systemd/system/sentineld.service.d/credentials.conf
systemctl daemon-reload
systemctl start sentinel-credentials.service
```

The root helper publishes read-only mode-0400 files for the daemon in
`/run/sentinel-fleet`. The daemon reads this directory through a read-only
mount. Check configuration and start or restart sentineld during enrollment.
On the administrator machine install and enable only the restore service.
Run admin commands as root with `reload_identity = true`, the CA at
`/var/lib/sentinel-credentials/ca.pem` and key, certificate, evidence and
recommendation paths under `/run/sentinel-credentials/`. Omit rotation_pins_file.

## Schedule the issuer

Create root-owned mode-0600 `/etc/sentinel/renewal.json`. Include every
identity and every DNS name and IP used to reach the hub. Loopback addresses
and localhost are included automatically. A missing production SAN will
interrupt connections on the next hub renewal.

```json
{"nodes":["hub","admin","web-a","web-b"],"hub_names":["fleet.example.internal"]}
```

In `/etc/sentinel/renewal.ssh` map each alias exactly to its enrolled machine.
Use explicit absolute paths outside home directories because the timer
protects home directories. Pin SSH host keys through a separate trusted
channel. Use a restricted, dedicated SSH identity and protect its private
key with an OS or hardware credential facility. Example for one alias follows.

```sshconfig
Host web-a
    HostName web-a.example.internal
    User root
    IdentityFile /run/credentials/sentinel-renew.service/renewal-ssh
    IdentitiesOnly yes
    UserKnownHostsFile /etc/sentinel/renewal.known_hosts
```

For that IdentityFile, supply a systemd-encrypted SSH credential named
`renewal-ssh` and configure a sentinel-renew.service drop-in with
`LoadCredentialEncrypted=renewal-ssh:/etc/credstore.encrypted/renewal-ssh`
under `[Service]`. Restrict the corresponding authorized key on each
destination to the issuer address and a forced command. For example use
`from="192.0.2.1",restrict,command="/usr/local/libexec/sentinel-lifecycle receive"`
before the public key. Do not grant the renewal key an interactive shell.

```sh
install -m 0644 deploy/sentinel-renew.service deploy/sentinel-renew.timer /etc/systemd/system/
systemctl daemon-reload
systemctl start sentinel-renew.service
systemctl enable --now sentinel-renew.timer
```

Every 30 minutes the issuer checks each node. At eight hours remaining,
the node generates a fresh ML-DSA-65 key and sends a CSR. The issuer sets
the subject, usage, SANs and one-day lifetime. It stages the new client
fingerprint on the hub alongside the active one before returning the leaf.
The node verifies the chain, usage, name, key match and lifetime, seals the
replacement, then publishes the certificate last. The hub checks its leaf
every two seconds. Agents check on the next sync cycle. Watch the timer,
service errors and remaining validity. Size the schedule for fleet size and
network latency. CA renewal and issuer trust changes remain operator tasks.

The pin file replaces static pins during managed operation. Only the TOML
peer list grants roles. Missing, unknown or duplicate mappings fail closed.
A previous pin works until its certificate expires or the next update removes
it. For emergency revocation, disable that peer in the issuer schedule,
set its pin array to empty in the hub's durable pins.json, and run
`sentinel-lifecycle restore` on the hub to publish the change. Also remove
the compromised SSH access. Check the live admin report for the expected
`certificate_sha256` and `hub_certificate_sha256` after rotation. If the
daemon failed startup with an expired identity, renew via SSH and restart it.

## Evidence retention

Hubs with an evidence key roll `state_dir/fleet-hub/tls.jsonl` at the smaller
of 128 MiB and `max_disk_bytes`. This is a separate budget from the fleet
audit journals. Reserve twice this capacity during atomic rollover. The hub
keeps recent signed rows unchanged and signs a boundary binding their first
predecessor and last digest. It carries forward idle peers with signed
checkpoint records preserving original observation times. The replacement
is synced and atomically renamed before appending resumes. Replay verifies
signatures and the retained chain with the independently configured key.

Choose enough capacity for every peer, a boundary and incoming records.
Allow at least 32 KiB per peer plus 96 KiB headroom and monitor free space.
An undersized budget, storage failure or invalid journal can still prevent
service. Preserve independent archives for longer retention. Rolling expires
old records. An external checkpoint is still needed to detect replacement
with an older valid file or truncation of a valid tail.

## Validation

```sh
cargo build --locked -p sentineld -p sentinelctl
cargo test --locked -p sentinel-crypto
python3 scripts/validate-lifecycle.py
```

On an isolated qualified machine with system credential access, run
`SENTINEL_TEST_SYSTEMD_CREDS=1 python3 scripts/validate-lifecycle.py`
to exercise the installed sealing backend. Use a disposable machine since
systemd may initialize its host secret. Test actual forced-command SSH,
service permissions, boot restoration, renewal failure alerts and TPM
unavailability separately before rolling out.

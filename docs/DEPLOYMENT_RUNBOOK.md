# Deploy SynapCores Sentinel to protect a Linux server

Clone or download from [synapcores.com/sentinel](https://synapcores.com/sentinel).
Use the ready-to-run 0.3.0 package for Linux on Intel/AMD x86-64 or ARM64/aarch64. Supported
customers do not need Rust or a compiler. Linux packages target the Ubuntu22.04 /
glibc2.35 baseline; each archive includes exact binary requirements and validation.

This guide configures continuous protection on a Linux system with systemd.
The separate, earlier macOS package can run discovery, sensors, decoys and reports; the implemented
nftables blocking backend requires Linux. Distribution service names and log
permissions can differ. The first-run scan reports unreadable checks explicitly.

## What the starter policy does

| Activity observed | Starter response |
| --- | --- |
| Five trusted SSH failures in60seconds | A600-second source-IP block when Linux enforcement is enabled. |
| Known exploit-path probes in the trusted NGINX log | Reach the blocking score and cut off subsequent source traffic. The triggering request may already have reached the application. |
| Credential stuffing across ten usernames | Reach the blocking score for verified sources. |
| Five login failures on an HTTP decoy | Reach the blocking score from the actual connected peer. |
| Thirty distinct normalized paths returning 400/403/404/405 in 30 seconds | Scan review with score 80; baseline blocking score is 100. Repeating one failing path does not count as thirty paths. |
| An IP in a configured active threat feed | Timed Linux feed block, subject to local protected ranges and coverage limits. |

Allowlisted and loopback sources are protected. Shared-source rate limiting is
advisory; configure the real application's rate limiter separately. Keep your
applications patched, secure SSH itself and use upstream protection for floods
that can saturate the network link.

## 1. Download and extract the matching binary

Check the host architecture:

```sh
uname -s
uname -m
```

Choose `sentineld-0.3.0-linux-x86_64.tar.gz` for Intel/AMD x86-64, or
`sentineld-0.3.0-linux-aarch64.tar.gz` for ARM64. Download the archive and its
matching `.tar.gz.sha256` file. For example, with the x86-64 pair in one directory:

```sh
sha256sum --check sentineld-0.3.0-linux-x86_64.tar.gz.sha256
tar -xzf sentineld-0.3.0-linux-x86_64.tar.gz
cd sentineld-0.3.0-linux-x86_64
```

Confirm the selected archive reports `OK` before extracting. Substitute the
matching ARM64 filenames on that architecture. Checksum verification applies to
the file you downloaded, not missing archives for other machines.

Inside the extracted release, set the paths used by the rest of this guide:

```sh
SENTINEL_BIN_DIR="$PWD/bin"
SENTINEL_DEPLOY_DIR="$PWD/deploy"
SENTINEL_SCRIPTS_DIR="$PWD/scripts"
```

## 2. Install dependencies, binaries and a service account

These commands are for a **new** Ubuntu deployment. Inspect existing accounts,
configuration and service files before adapting this to an existing install.
The guide does not overwrite an existing operator's profile without review.

```sh
sudo apt-get update
sudo apt-get install -y nftables iproute2 curl python3 openssl
sudo install -m 0755 "$SENTINEL_BIN_DIR/sentineld" \
  "$SENTINEL_BIN_DIR/sentinelctl" "$SENTINEL_BIN_DIR/sentinel-enforcer" \
  /usr/local/bin/
sudo useradd --system --user-group --home-dir /var/lib/sentineld \
  --shell /usr/sbin/nologin sentineld
sudo usermod -aG systemd-journal,adm sentineld
sudo install -d -o root -g sentineld -m 0750 /etc/sentineld
sudo install -d -o sentineld -g sentineld -m 0700 /var/lib/sentineld
sudo install -d -o root -g root -m 0700 /var/lib/sentinel-enforcer
```

`systemd-journal` and `adm` are Ubuntu group choices. Confirm that the service
account can read the intended SSH journal and any selected web log. Do not make
private logs world-readable to get a green sensor status.

## 3. Generate the first-run scan and starter profile

```sh
sudo -u sentineld /usr/local/bin/sentinelctl setup \
  --state-dir /var/lib/sentineld --no-prompt
sudo -u sentineld /usr/local/bin/sentinelctl lockdown show \
  --plan /var/lib/sentineld/lockdown-plan.json
```

Setup creates `environment.json`, `lockdown-plan.json` and `config.toml` in the
private state directory. It does not start protection or approve a hardening
plan. The automatically generated profile enables default feeds, but this
**setup-only** command does not run their updater. The production profile below
starts with intelligence disabled so dry-run review does not duplicate an
immediate publisher fetch when the privileged updater is later armed.

Review unknown/unreadable checks and local findings. This scan is a local
configuration assessment, not a complete package/CVE vulnerability scan.

## 4. Build a production profile with a real management exemption

The following input-and-generation block asks for the **actual** administrator
or VPN source range. It rejects a blanket `/0` exemption and the familiar
TEST-NET documentation ranges. Those addresses must never be used as a pretend
production allowlist. Choose a range narrow enough to protect authorized access
without exempting the Internet.

```sh
read -r -p 'Actual management/VPN CIDR: ' SENTINEL_MANAGEMENT_CIDR
SENTINEL_PROFILE=$(mktemp)
chmod 0600 "$SENTINEL_PROFILE"
python3 - "$SENTINEL_MANAGEMENT_CIDR" > "$SENTINEL_PROFILE" <<'PROFILE'
import ipaddress
import json
import sys

network = ipaddress.ip_network(sys.argv[1], strict=False)
if network.prefixlen == 0:
    raise SystemExit('A /0 exemption would disable source blocking.')
for example in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32'):
    reserved = ipaddress.ip_network(example)
    if network.version == reserved.version and network.overlaps(reserved):
        raise SystemExit('Use your real management range, not a documentation range.')
print('''mode = "dry-run"
state_dir = "/var/lib/sentineld"
enforcer_socket = "/run/sentinel-enforcer/enforcer.sock"
metrics_bind = "127.0.0.1:9789"
max_spool_bytes = 268435456
queue_capacity = 16384''')
print('allowlist = [' + json.dumps(str(network)) + ']')
print('''shared_sources = []

[policy]
ssh_failures = 5
http_scan_requests = 30
stuffing_users = 10
block_score = 100
triage_score = 40
base_ttl_secs = 600
max_ttl_secs = 86400
max_blocks_per_minute = 200
max_sources = 65536

[discovery]
enabled = true
auto_sensors = false
prompt_lockdown = true
rescan_secs = 86400

[reporting]
enabled = true
max_recent = 256
export_interval_secs = 60

[intel]
enabled = false

[[sensors]]
kind = "journald"
units = ["ssh.service"]
parser = "ssh"

[[honeypots]]
name = "web-decoy"
protocol = "http"
bind = "127.0.0.1:8088"
public_bind = false
max_connections = 64
max_connections_per_source = 16
max_new_connections_per_sec = 2000
max_new_connections_per_source_per_sec = 100
max_tracked_sources = 4096
read_timeout_ms = 2000
max_bytes = 8192
''')
PROFILE
```

If the Python command reports a rejected range or fails, stop here; do not
install an empty or partial profile. On success, inspect the file and install it
under root control:

```sh
cat "$SENTINEL_PROFILE"
sudo install -o root -g sentineld -m 0640 "$SENTINEL_PROFILE" \
  /etc/sentineld/config.toml
rm -f "$SENTINEL_PROFILE"
sudo -u sentineld /usr/local/bin/sentineld --check-config \
  --config /etc/sentineld/config.toml
```

The explicit production configuration is `/etc/sentineld/config.toml`.
The generated `/var/lib/sentineld/config.toml` remains a starter profile; the
supplied services do not use it. The enforcer requires an absolute, root-owned
configuration with safe root-controlled ancestors. It refuses a detector-owned
configuration or a group/world-writable privileged path. The daemon can read the
production profile through its group but cannot modify it.

Confirm `ssh.service` with `systemctl status ssh.service`; change the unit in the
profile if your server uses `sshd.service` or another supported unit. Confirm the
chosen loopback ports are available; if 9789 is occupied, choose another
loopback port and use that same port for the dashboard and remote tunnel.

### Add NGINX only when that log exists and is trusted

Use `sudoedit /etc/sentineld/config.toml` to append:

```toml
[[sensors]]
kind = "file_tail"
path = "/var/log/nginx/access.log"
parser = "nginx"
from_start = false
```

The supported parser expects a combined-style NGINX format, including quoted
request, referrer and user-agent fields. Its first address must identify the
actual connection peer. Do not substitute arbitrary `X-Forwarded-For` input or
an application-written claim. Keep the log and its writer under trusted local
control. `from_start = false` observes new activity instead of treating an old
backlog as current attacks.

If a reverse proxy or shared gateway is the TCP peer, review that architecture
before using an IP block. Put shared office/proxy ranges in `shared_sources`
where appropriate, and use the proxy's authenticated client identity/rate-limit
controls. Blocking a shared upstream address can affect everyone behind it;
Sentinel's source-IP firewall is not a transparent per-customer proxy limiter.

### Change scan blocking only after reviewing normal traffic

At `block_score = 100`, an error-scan rule contributing 80 is not an automatic
block by itself. Lowering `block_score` to 80 makes that rule eligible for the
normal block path, but also changes the response to other rules at that score.
Review false positives and shared sources in dry-run first. No setting changes
the software into a universal exploit detector.

### Public honeypots are a separate exposure decision

The starter decoy is loopback-only. It sees only traffic that reaches that
listen address; it does not attract Internet probes. To expose a decoy, choose a
dedicated isolated interface/address and unused port, set `public_bind = true`,
and review the host/provider ingress policy for that decoy. Do not redirect
production traffic or publish a new public listener merely to follow this guide.
Keep the real application separate. Admission limits protect decoy work, not the
bandwidth of the whole host or an unrelated web/SSH service.

## 5. Install the supplied systemd units

Run from the extracted bundle or source tree with the directory variables still
set. The placeholder UID is replaced in a temporary copy, never by giving the
daemon general firewall privileges:

```sh
SENTINEL_UID=$(id -u sentineld)
SENTINEL_ENFORCER_UNIT=$(mktemp)
sed "s/SENTINEL_UID/$SENTINEL_UID/g" \
  "$SENTINEL_DEPLOY_DIR/sentinel-enforcer.service" > "$SENTINEL_ENFORCER_UNIT"
sudo install -o root -g root -m 0644 "$SENTINEL_ENFORCER_UNIT" \
  /etc/systemd/system/sentinel-enforcer.service
rm -f "$SENTINEL_ENFORCER_UNIT"
sudo install -o root -g root -m 0644 "$SENTINEL_DEPLOY_DIR/sentineld.service" \
  /etc/systemd/system/sentineld.service
sudo systemctl daemon-reload
sudo systemctl enable --now sentineld
sudo systemctl status sentineld --no-pager
sudo journalctl -u sentineld -n 30 --no-pager
```

Keep the enforcer stopped during dry-run: it explicitly requires
`mode = "enforce"`. The daemon unit uses the dedicated account without firewall
capabilities. The root enforcer unit has the narrow network-administration
capability, protected filesystem settings, private state and a peer-UID check.

## 6. Review dry-run and validate the packet path in a lab

The local dashboard is `http://127.0.0.1:9789/report`. Check active sensor rows,
errors, source identity and `would_block` activity. An HTTP log line or a dry-run
proposal does not mean the firewall dropped a packet.

The supplied lab uses isolated Linux namespaces and an independent health
service, not a public target. On a disposable test VM with the installed tools:

```sh
sudo bash "$SENTINEL_SCRIPTS_DIR/linux-netns-validation.sh" \
  --skip-build --bin-dir /usr/local/bin
```

It checks actual IPv4/IPv6 packet drops, SSH and honeypot triggers, protected
control traffic, and kernel expiry after process death. The synthetic identities
belong to the lab. Do not brute-force a real account or an external server to
make a dashboard look active.

## 7. Arm Linux enforcement

After reviewing the profile, keep your tested management session and recovery
access available. Stop the daemon, edit the **existing** mode field to
`mode = "enforce"`, validate, then start the helper:

```sh
sudo systemctl stop sentineld
sudoedit /etc/sentineld/config.toml
sudo -u sentineld /usr/local/bin/sentineld --check-config \
  --config /etc/sentineld/config.toml
sudo systemctl enable --now sentinel-enforcer
sudo systemctl status sentinel-enforcer --no-pager
sudo journalctl -u sentinel-enforcer -n 30 --no-pager
sudo sh -c 'for attempt in 1 2 3 4 5 6 7 8 9 10; do
  test -S /run/sentinel-enforcer/enforcer.sock && exit 0
  sleep 1
done
exit 1'
sudo systemctl start sentineld
```

If helper startup, configuration validation or socket readiness fails, stop and
resolve it before assuming protection. In the dashboard, a `block` is the
proposal; only a successful separate enforcement result is an applied block.
Examine enforcer errors with `journalctl -u sentinel-enforcer`.

The helper manages its own `table inet sentineld`; it does not flush the host's
other firewall rules. Existing kernel block deadlines remain temporary after a
daemon exit. Stopping the services is not an immediate unblock command; their
kernel entries expire on their existing deadlines.

## 8. View activity and export useful reports

```sh
# On the server or through a matching-port authenticated tunnel:
curl http://127.0.0.1:9789/healthz
curl http://127.0.0.1:9789/api/report
curl http://127.0.0.1:9789/metrics
sudo -u sentineld /usr/local/bin/sentinelctl status \
  --config /etc/sentineld/config.toml
sudo -u sentineld /usr/local/bin/sentinelctl report \
  /var/lib/sentineld/audit.jsonl --output /var/lib/sentineld/manual-report
```

The HTML dashboard refreshes every 15 seconds. The default periodic export is
once per minute beneath `/var/lib/sentineld/reports/`, with a dated snapshot
folder. Standalone report export verifies the local journal first. Reports show
sources, rules, proposed actions, actual outcomes, and sensor/component health.
Monitor losses and storage capacity, and archive deliberately before the bounded
journal fills. Raw passwords and request bodies are not part of this report.

## 9. Remote administration has to authenticate first

There is no built-in dashboard login or TLS listener in this version. Keep its
backend private. From a workstation with an existing approved SSH account:

```sh
ssh -N -T -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:9789:127.0.0.1:9789 approved-user@your-server
```

Then open `http://127.0.0.1:9789/report` on that workstation. The local port must
match the daemon's port because of its Host check. Use your actual approved
account and host; the command above is a deployment reference, not a connection
made by this guide. A shared browser URL needs a separately authenticated HTTPS
gateway with authorization/session controls and identity-provider MFA. See
`docs/REMOTE_ACCESS.md`; do not publish port 9789 directly. A VPN alone does not
make the remote host's loopback interface reachable.

## 10. Optional layers after the base protection works

### Threat intelligence

Replace the existing disabled `[intel]` section with the following and append the
feed entries; do not create a duplicate `[intel]` table. Restart both services
after reviewing the root-owned configuration. The example below deliberately
uses the publisher's 24-hour minimum attempt schedule:

```toml
[intel]
enabled = true
max_total_entries = 100000
allow_loopback_http = false

[[intel.feeds]]
name = "spamhaus-drop-v4"
url = "https://www.spamhaus.org/drop/drop_v4.json"
format = "spamhaus_json"
interval_secs = 86400
ttl_secs = 172800
weight = 100
kernel = true
```

In enforce mode the privileged helper independently downloads and validates
kernel feeds in its private cache. It does not accept arbitrary bulk IP lists
from the detector. Follow publisher limits and `docs/THREAT_FEEDS.md` when
transitioning from a previous dry-run feed fetch or adding other sources.

### SynapCores triage

For a new interactive profile, `sentineld` offers managed SynapCores and OpenAI
setup. An unattended foreground launch uses
`sentineld --no-prompt --ai-key-file /private/openai.key`. The file contains one
raw key and must be a regular, single-link file owned by the daemon's effective
account with mode `0600` or stricter. Cloud triage sends bounded incident evidence
to the operator's paid provider account. No local model download is needed for
the managed OpenAI profile.

For the installed service, provision the key with your secret-management workflow
at `/etc/sentineld/openai.key`, owned by `sentineld`, mode `0600`. A key stored in
an administrator's home is hidden by the supplied service's `ProtectHome`
setting. Merge the following tables into the existing root-controlled profile;
replace existing tables rather than appending duplicate TOML headers:

```toml
[managed_backend]
enabled = true
api_key_file = "/etc/sentineld/openai.key"
provider = "openai"
model = "gpt-6.2-astra"
download_if_missing = true

[triage]
enabled = true
persona = "sentinel_triage"
model = "gpt-6.2-astra"
auto_block = false
review_blocked = true
benign_sample_every = 1000
max_attempts = 2
timeout_secs = 120
```

Restart the daemon after validating the profile. The managed backend downloads
the pinned, checksum-verified SynapCores 2.5.1-ce portable runtime when absent,
starts its own private authenticated TLS instance, and retains data and
credentials under `/var/lib/sentineld/managed-synapcores`. Preserve that private
state through restarts. Do not replace the derived `[synapcores]` endpoint with
an unrelated manual connection. The engine has separate Community Edition terms
and runtime requirements.

An optional `managed_backend.engine_bin` must be an absolute path to an already
trusted executable owned by `sentineld`; its sibling `lib/` files must also be
owned by that account and not writable by other users. Preserve the complete
portable runtime layout. A root-owned shared engine binary is not a valid owned
managed runtime for this service. Use an existing authenticated engine if the
daemon should not own the process.

The dashboard's AI analysis section distinguishes pending setup, unavailable
service and actual typed verdicts. It shows provider/model, explanation,
model-reported confidence and separate policy/enforcement outcomes. Managed
cloud usage is capped at 100 actual upstream requests per UTC day and 2048
generated tokens per request; these limits do not guarantee a dollar amount.
AI is advisory by default, and local deterministic detection keeps running
through provider failures. See [qualification and remaining errors](AI_QUALIFICATION.md)
before considering any model-driven action.

For an existing authenticated SynapCores engine with an already-installed model,
use the separate manual configuration below instead of `[managed_backend]`.
Disable managed mode when changing to this path. Put its credential in an
owner-only file readable by the service account; never put the credential value
in a shell command, configuration example, report or video:

```toml
[synapcores]
url = "http://127.0.0.1:8080"
token_file = "/etc/sentineld/synapcores.token"
timeout_secs = 120

[triage]
enabled = true
model = "qwen2.5:7b"
auto_block = false
```

The operator installs their own token file with owner `sentineld`, group
`sentineld`, mode 0600 under the root-controlled configuration directory. Keep
model-driven blocking off until the chosen model is qualified for this workload.
Deterministic rules do not wait for a model. Read `docs/TRIAGE.md` before arming
model suggestions; a confidence number is not an accuracy guarantee.

### Fleet

Provision separate host credentials and review the generated profiles; this does
not install services or publicly bind a hub for you:

```sh
sentinelctl fleet provision ./fleet-pki --hosts edge-a,edge-b \
  --hub-name your-real-hub-hostname --days 7
```

The command requires a new private provisioning directory. Protect CA and
administrator signing material; distribute only each host's own identity and
trust material. Follow `docs/FLEET.md` for deployment, roles, rotation and any
opt-in cross-host action. Local verified activity and the receiving host's policy
still control automatic enforcement.

## 11. Host-hardening approval is separate from blocking

Review the displayed plan ID. SSH authentication changes additionally require a
proved supported service configuration and independently tested non-root key
access. With that review and recovery access complete, an operator can apply the
exact plan:

```sh
sudo sentinelctl lockdown apply \
  --plan /var/lib/sentineld/lockdown-plan.json --approve EXACT_REVIEWED_PLAN_ID
# SSH changes additionally need --operator-key-confirmed after the access test.
# Roll back with the returned manifest and the matching approval ID:
sudo sentinelctl lockdown rollback \
  --manifest /var/lib/sentineld-lockdown/EXACT_REVIEWED_PLAN_ID.json \
  --approve EXACT_REVIEWED_PLAN_ID
```

The uppercase IDs above must be replaced by the actual reviewed values. This
runbook does not approve a plan or execute a hardening transaction.

## Configuration details

Use the supplied `config/sentineld.toml`, each program's `--help`, and the
current feature guides for accepted settings. [Automatic triage](TRIAGE.md) and
the [SynapCores integration](SYNAPCORES.md) explain the new managed AI settings.
The older video configuration catalog predates these additions and is not an
exhaustive reference for 0.3.0. The deployment workflow here follows the current
configuration types, service units, sensor parsers and enforcer authority checks.

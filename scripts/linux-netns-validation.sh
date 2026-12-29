#!/usr/bin/env bash
# Real packet tests, exclusively inside two newly-created Linux network namespaces.
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(CDPATH= cd -- "$script_dir/.." && pwd)
bin_dir="$repo_dir/target/debug"
skip_build=0
keep_artifacts=0
while (($#)); do
    case "$1" in
        --skip-build) skip_build=1; shift ;;
        --keep-artifacts) keep_artifacts=1; shift ;;
        --bin-dir) [[ $# -ge 2 ]] || { echo '--bin-dir requires a path' >&2; exit 2; }; bin_dir=$2; shift 2 ;;
        --help|-h)
            echo 'Usage: scripts/linux-netns-validation.sh [--skip-build] [--bin-dir PATH] [--keep-artifacts]'
            echo 'Builds locally, then uses sudo for an isolated Linux nftables lab.'
            exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done
[[ $(uname -s) == Linux ]] || { echo 'This lab requires Linux; use scripts/validate.py on macOS.' >&2; exit 1; }
if [[ $skip_build == 0 ]]; then
    command -v cargo >/dev/null || { echo 'Cargo is required; build as your normal user first, then pass --skip-build.' >&2; exit 1; }
    (cd -- "$repo_dir" && cargo build --locked --workspace)
fi
bin_dir=$(CDPATH= cd -- "$bin_dir" && pwd)
if [[ $EUID -ne 0 ]]; then
    command -v sudo >/dev/null || { echo 'Root is required for network namespaces; sudo is unavailable.' >&2; exit 1; }
    sudo_args=(--skip-build --bin-dir "$bin_dir")
    if [[ $keep_artifacts == 1 ]]; then sudo_args+=(--keep-artifacts); fi
    exec sudo -- bash "$script_dir/linux-netns-validation.sh" "${sudo_args[@]}"
fi
for command_name in ip nft curl python3; do
    command -v "$command_name" >/dev/null || { echo "Missing Linux dependency: $command_name" >&2; exit 1; }
done
ip_bin=$(command -v ip)
nft_bin=$(command -v nft)
[[ $ip_bin == /* && $nft_bin == /* ]] || { echo 'ip and nft must resolve to absolute executable paths.' >&2; exit 1; }
for binary_name in sentineld sentinel-enforcer sentinelctl; do
    [[ -x "$bin_dir/$binary_name" ]] || { echo "Missing $bin_dir/$binary_name; run cargo build --locked --workspace first." >&2; exit 1; }
done

umask 077
work=$(mktemp -d /tmp/sentinel-netns.XXXXXX)
suffix=${work##*.}
server_ns="sentinel-s-$suffix"
client_ns="sentinel-c-$suffix"
server_veth="sds$suffix"
client_veth="sdc$suffix"
server_created=0
client_created=0
veth_created=0
daemon_pid=''
enforcer_pid=''
health4_pid=''
health6_pid=''
cleanup() {
    result=$?
    trap - EXIT
    for process_id in "$daemon_pid" "$enforcer_pid" "$health4_pid" "$health6_pid"; do
        if [[ -n $process_id ]]; then kill -KILL "$process_id" 2>/dev/null || true; fi
    done
    for process_id in "$daemon_pid" "$enforcer_pid" "$health4_pid" "$health6_pid"; do
        if [[ -n $process_id ]]; then wait "$process_id" 2>/dev/null || true; fi
    done
    if [[ $server_created == 1 ]]; then "$ip_bin" netns del "$server_ns" 2>/dev/null || true; fi
    if [[ $client_created == 1 ]]; then "$ip_bin" netns del "$client_ns" 2>/dev/null || true; fi
    if [[ $veth_created == 1 ]]; then
        "$ip_bin" link del "$server_veth" 2>/dev/null || true
        "$ip_bin" link del "$client_veth" 2>/dev/null || true
    fi
    if [[ $result != 0 ]]; then
        echo 'Linux namespace validation FAILED. Recent process logs:' >&2
        for log_name in enforcer daemon health4 health6; do
            if [[ -f "$work/$log_name.log" ]]; then
                echo "--- $log_name ---" >&2
                tail -n 30 "$work/$log_name.log" >&2 || true
            fi
        done
    fi
    if [[ $keep_artifacts == 1 ]]; then
        echo "Lab artifacts: $work"
    else
        rm -rf -- "$work"
    fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"$ip_bin" netns add "$server_ns"
server_created=1
"$ip_bin" netns add "$client_ns"
client_created=1
"$ip_bin" link add "$server_veth" type veth peer name "$client_veth"
veth_created=1
"$ip_bin" link set "$server_veth" netns "$server_ns"
"$ip_bin" link set "$client_veth" netns "$client_ns"
for namespace_name in "$server_ns" "$client_ns"; do "$ip_bin" -n "$namespace_name" link set lo up; done
"$ip_bin" -n "$server_ns" addr add 198.18.0.1/24 dev "$server_veth"
"$ip_bin" -n "$client_ns" addr add 198.18.0.2/24 dev "$client_veth"
# Separate real source addresses exercise config allowlist, HTTP attacks and gateway protection.
for client_ip in 198.18.0.3 198.18.0.4 198.18.0.5 198.18.0.254; do
    "$ip_bin" -n "$client_ns" addr add "$client_ip/24" dev "$client_veth"
done
"$ip_bin" -n "$server_ns" link set "$server_veth" up
"$ip_bin" -n "$client_ns" link set "$client_veth" up
"$ip_bin" -n "$server_ns" route add default via 198.18.0.254 dev "$server_veth"
# The client has no default route or host uplink. No packets can leave this pair.
ipv6=0
if "$ip_bin" -n "$server_ns" -6 addr add fd42:7365:6e74::1/64 dev "$server_veth" nodad 2>/dev/null \
    && "$ip_bin" -n "$client_ns" -6 addr add fd42:7365:6e74::2/64 dev "$client_veth" nodad 2>/dev/null; then
    ipv6=1
else
    echo 'SKIP: IPv6 is disabled in this kernel or namespace configuration.'
fi

cat > "$work/health.py" <<'PY'
from http.server import BaseHTTPRequestHandler
# HTTPServer.server_bind performs reverse DNS in a namespace with no DNS route.
from socketserver import TCPServer
import socket
import sys
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"ok\n")
    def log_message(self, *args):
        pass
class Server(TCPServer):
    allow_reuse_address = True
    address_family = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
Server((sys.argv[1], 18089), Handler).serve_forever()
PY
"$ip_bin" netns exec "$server_ns" python3 "$work/health.py" 198.18.0.1 >"$work/health4.log" 2>&1 &
health4_pid=$!
if [[ $ipv6 == 1 ]]; then
    "$ip_bin" netns exec "$server_ns" python3 "$work/health.py" fd42:7365:6e74::1 >"$work/health6.log" 2>&1 &
    health6_pid=$!
fi

touch "$work/auth.log"
mkdir "$work/state"
cat > "$work/config.toml" <<TOML
mode = "enforce"
state_dir = "$work/state"
enforcer_socket = "$work/enforcer.sock"
metrics_bind = "127.0.0.1:9789"
allowlist = ["198.18.0.3/32"]
queue_capacity = 4096
max_spool_bytes = 16777216
[policy]
base_ttl_secs = 5
max_ttl_secs = 5
ssh_failures = 5
[[sensors]]
kind = "file_tail"
path = "$work/auth.log"
parser = "ssh"
from_start = true
[[honeypots]]
name = "netns-http"
protocol = "http"
bind = "198.18.0.1:18088"
public_bind = true
read_timeout_ms = 500
max_bytes = 4096
max_connections = 16
TOML
"$bin_dir/sentineld" --config "$work/config.toml" --check-config

nft_server() { "$ip_bin" netns exec "$server_ns" "$nft_bin" "$@"; }
client_curl() {
    local source_ip=$1
    shift
    "$ip_bin" netns exec "$client_ns" curl --noproxy '*' --interface "$source_ip" \
        --connect-timeout 0.3 --max-time 0.6 --silent "$@"
}
assert_http() {
    local source_ip=$1 url=$2 expected=$3 code
    code=$(client_curl "$source_ip" --output /dev/null --write-out '%{http_code}' "$url")
    [[ $code == "$expected" ]] || { echo "Expected HTTP $expected from $source_ip, got $code" >&2; return 1; }
}
assert_dropped() {
    local source_ip=$1 url=$2
    if client_curl "$source_ip" --output /dev/null "$url"; then
        echo "Blocked source $source_ip still reached $url" >&2
        return 1
    fi
}
wait_for_http() {
    local source_ip=$1 url=$2
    for _ in {1..100}; do
        if client_curl "$source_ip" --fail --output /dev/null "$url"; then return 0; fi
        sleep 0.05
    done
    echo "Independent health service never became ready at $url" >&2
    return 1
}
kernel_has() {
    local target_ip=$1 set_name=$2
    nft_server -j list set inet sentineld "$set_name" > "$work/$set_name.json"
    python3 - "$target_ip" "$work/$set_name.json" <<'PY'
import json, sys
target = sys.argv[1]
for item in json.load(open(sys.argv[2]))["nftables"]:
    for element in item.get("set", {}).get("elem", []):
        value = element if isinstance(element, str) else element.get("elem", element).get("val")
        if value == target:
            sys.exit(0)
sys.exit(1)
PY
}
wait_for_kernel() {
    local target_ip=$1 set_name=$2
    for _ in {1..40}; do
        if kernel_has "$target_ip" "$set_name"; then return 0; fi
        kill -0 "$daemon_pid" "$enforcer_pid" 2>/dev/null || return 1
        sleep 0.05
    done
    echo "No kernel element appeared for $target_ip" >&2
    return 1
}
append_failures() {
    local source_ip=$1
    for _ in {1..5}; do
        printf 'Nov 30 00:00:00 lab sshd[42]: Failed password for invalid user synthetic from %s port 40000 ssh2\n' "$source_ip" >> "$work/auth.log"
    done
}

"$ip_bin" netns exec "$server_ns" "$bin_dir/sentinel-enforcer" --config "$work/config.toml" \
    --allowed-uid "$(id -u)" --nft-path "$nft_bin" --ip-path "$ip_bin" --intel-state-dir "$work/enforcer-intel" >"$work/enforcer.log" 2>&1 &
enforcer_pid=$!
for _ in {1..100}; do
    [[ -S "$work/enforcer.sock" ]] && break
    kill -0 "$enforcer_pid" 2>/dev/null || { echo 'Enforcer exited before readiness.' >&2; exit 1; }
    sleep 0.05
done
[[ -S "$work/enforcer.sock" ]] || { echo 'Enforcer socket never became ready.' >&2; exit 1; }
"$ip_bin" netns exec "$server_ns" "$bin_dir/sentineld" --config "$work/config.toml" >"$work/daemon.log" 2>&1 &
daemon_pid=$!
for _ in {1..100}; do
    if "$ip_bin" netns exec "$server_ns" curl --noproxy '*' --silent --fail --max-time 0.3 http://127.0.0.1:9789/healthz >/dev/null; then break; fi
    kill -0 "$daemon_pid" 2>/dev/null || { echo 'Daemon exited before readiness.' >&2; exit 1; }
    sleep 0.05
done
"$ip_bin" netns exec "$server_ns" curl --noproxy '*' --silent --fail --max-time 1 http://127.0.0.1:9789/healthz >/dev/null
wait_for_http 198.18.0.2 http://198.18.0.1:18089/
if [[ $ipv6 == 1 ]]; then wait_for_http fd42:7365:6e74::2 'http://[fd42:7365:6e74::1]:18089/'; fi
assert_http 198.18.0.2 http://198.18.0.1:18089/ 200
assert_http 198.18.0.3 http://198.18.0.1:18089/ 200
if [[ $ipv6 == 1 ]]; then assert_http fd42:7365:6e74::2 'http://[fd42:7365:6e74::1]:18089/' 200; fi

# Reach the actual enforcer over its typed Unix protocol. Every command must be refused.
python3 - "$work/enforcer.sock" <<'PY'
import json, socket, sys
requests = [
    {"target": target, "ttl_secs": 5}
    for target in ("198.18.0.1", "198.18.0.3", "198.18.0.254", "127.0.0.1", "::ffff:127.0.0.1", "198.18.0.0/24")
]
requests += [{"target":"198.18.0.2","ttl_secs":86401},
             {"target":"198.18.0.2","ttl_secs":5,"command":"flush ruleset"}]
for request in requests:
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        client.connect(sys.argv[1])
        client.sendall(json.dumps(request).encode() + b"\n")
        reply = bytearray()
        while not reply.endswith(b"\n"):
            chunk = client.recv(2048)
            assert chunk, "enforcer closed without refusal"
            reply.extend(chunk)
            assert len(reply) <= 4096
        assert json.loads(reply)["applied"] is False, request
print("PASS: local, configured allowlist, discovered gateway, loopback, CIDR, TTL and schema guards")
PY

# A compromised command sender must not turn a long-lived block into a shorter
# one. This phase completes before the later crash-test blocks are created.
python3 - "$work/enforcer.sock" <<'PY'
import json, socket, sys, time
for ttl in (5, 1):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(2)
        client.connect(sys.argv[1])
        client.sendall(json.dumps({"target":"198.18.0.5", "ttl_secs":ttl}).encode() + b"\n")
        reply = bytearray()
        while not reply.endswith(b"\n"):
            chunk = client.recv(2048)
            assert chunk, "enforcer closed without acknowledgement"
            reply.extend(chunk)
            assert len(reply) <= 4096
        assert json.loads(reply)["applied"] is True, reply
time.sleep(1.2)
PY
kernel_has 198.18.0.5 blocked_v4 || { echo 'An existing block was shortened by a later one-second request.' >&2; exit 1; }
assert_dropped 198.18.0.5 http://198.18.0.1:18089/
echo 'PASS: a later short-TTL command did not shorten the existing kernel block'

# A known exploit request from the configured operator source must stay reachable.
assert_http 198.18.0.3 http://198.18.0.1:18088/.env 404
if kernel_has 198.18.0.3 blocked_v4; then echo 'Allowlisted source was added to the kernel set.' >&2; exit 1; fi

# Trusted local log replay tests the SSH parser; actual HTTP requests independently
# test completed TCP sessions and honeypot auth-failure detection.
append_failures 198.18.0.2
wait_for_kernel 198.18.0.2 blocked_v4
for attempt in {1..5}; do
    code=$(client_curl 198.18.0.4 --output /dev/null --write-out '%{http_code}' \
        --request POST --data 'username=synthetic&password=sentinel-lab-only' http://198.18.0.1:18088/login) || code=000
    if [[ $attempt -lt 5 && $code != 401 ]]; then echo "Login attempt $attempt returned $code, expected 401." >&2; exit 1; fi
done
wait_for_kernel 198.18.0.4 blocked_v4
if [[ $ipv6 == 1 ]]; then
    append_failures fd42:7365:6e74::2
    wait_for_kernel fd42:7365:6e74::2 blocked_v6
fi
assert_dropped 198.18.0.2 http://198.18.0.1:18089/
assert_dropped 198.18.0.4 http://198.18.0.1:18089/
if [[ $ipv6 == 1 ]]; then assert_dropped fd42:7365:6e74::2 'http://[fd42:7365:6e74::1]:18089/'; fi
assert_http 198.18.0.3 http://198.18.0.1:18089/ 200
nft_server -j list table inet sentineld > "$work/table.json"
python3 - "$work/table.json" <<'PY'
import json, sys
packets = 0
for item in json.load(open(sys.argv[1]))["nftables"]:
    for expr in item.get("rule", {}).get("expr", []):
        packets += expr.get("counter", {}).get("packets", 0)
assert packets > 0, "no packet hit the actual nft drop rules"
print(f"PASS: real nft drop rules counted {packets} packets")
PY

# Wait for acknowledged enforcement and a drained audit queue before the crash.
# Otherwise deliberately killing an active disk write could test journal-tail
# recovery instead of the kernel timeout property this lab is meant to measure.
expected_blocks=$((2 + ipv6))
audit_ready=0
for _ in {1..40}; do
    "$ip_bin" netns exec "$server_ns" curl --noproxy '*' --silent --fail --max-time 0.3 \
        http://127.0.0.1:9789/metrics > "$work/metrics.txt"
    if python3 - "$work/metrics.txt" "$expected_blocks" <<'PY'
import sys
metrics = dict(line.split() for line in open(sys.argv[1]) if line.strip())
assert int(metrics["sentinel_audit_errors_total"]) == 0, "audit errors occurred"
sys.exit(0 if int(metrics["sentinel_blocks_applied_total"]) >= int(sys.argv[2])
         and int(metrics["sentinel_audit_queue_depth"]) == 0 else 1)
PY
    then audit_ready=1; break; fi
    sleep 0.025
done
[[ $audit_ready == 1 ]] || { echo 'Acknowledged enforcement and audit drain did not complete before the crash test.' >&2; exit 1; }
"$bin_dir/sentinelctl" verify-audit "$work/state/audit.jsonl"

# SIGKILL deliberately bypasses graceful process cleanup. The health service is
# independent, so a later success proves kernel expiry, not daemon behavior.
kill -KILL "$daemon_pid" "$enforcer_pid"
wait "$daemon_pid" 2>/dev/null || true
wait "$enforcer_pid" 2>/dev/null || true
daemon_pid=''
enforcer_pid=''
kernel_has 198.18.0.2 blocked_v4 || { echo 'Block expired before the crash check; rerun on an idle test VM.' >&2; exit 1; }
assert_dropped 198.18.0.2 http://198.18.0.1:18089/
assert_http 198.18.0.3 http://198.18.0.1:18089/ 200
sleep 5.2
if kernel_has 198.18.0.2 blocked_v4; then echo 'Kernel did not expire the IPv4 block.' >&2; exit 1; fi
if kernel_has 198.18.0.4 blocked_v4; then echo 'Kernel did not expire the honeypot block.' >&2; exit 1; fi
assert_http 198.18.0.2 http://198.18.0.1:18089/ 200
assert_http 198.18.0.4 http://198.18.0.1:18089/ 200
if [[ $ipv6 == 1 ]]; then
    if kernel_has fd42:7365:6e74::2 blocked_v6; then echo 'Kernel did not expire the IPv6 block.' >&2; exit 1; fi
    assert_http fd42:7365:6e74::2 'http://[fd42:7365:6e74::1]:18089/' 200
fi
"$bin_dir/sentinelctl" verify-audit "$work/state/audit.jsonl"
echo 'PASS: daemon-to-enforcer blocks, real packet drops, allowlist, and kernel expiry after both processes were killed.'
echo "IPv6 exercised: $ipv6. No host firewall rules were changed."

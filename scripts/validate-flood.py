#!/usr/bin/env python3
"""Bounded flood/slow-client recovery exercise against this daemon's loopback decoys.

Never targets an external service or changes a firewall. Measures this fixed
workload; it is not evidence of volumetric DDoS absorption capacity.
"""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
APACHE = b"\r\nServer: Apache/2.2.22 (Unix)\r\n"


def reserve(family=socket.AF_INET):
    listener = socket.socket(family)
    listener.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
    return listener


def exchange(address, payload):
    output = bytearray()
    try:
        with socket.create_connection(address, timeout=2) as client:
            client.settimeout(2)
            client.sendall(payload)
            while True:
                try:
                    chunk = client.recv(4096)
                except (ConnectionResetError, TimeoutError):
                    break
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > 4096:
                    raise AssertionError("unbounded decoy response")
            return bytes(output)
    except (ConnectionResetError, BrokenPipeError, TimeoutError):
        return bytes(output)


def wait_for(predicate, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result:
                return result
        except (OSError, ValueError):
            pass
        time.sleep(0.02)
    raise AssertionError("bounded test progress deadline exceeded")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--connections", type=int, default=1000)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1000 <= args.connections <= 10000:
        parser.error("connections must be 1000..10000")
    binary = args.bin_dir.resolve() / "sentineld"
    assert binary.is_file(), "build the daemon first"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    report = {"passed": False, "connections": args.connections, "scope": "loopback connection/request/slow-client flood and bounded-resource recovery; no volumetric DDoS claim"}
    reservations = [reserve(), reserve()]
    try:
        reservations.append(reserve(socket.AF_INET6))
    except OSError:
        for item in reservations:
            item.close()
        raise AssertionError("IPv6 loopback is required to prove independent-source service during this test")
    attack_port, metrics_port, control_port = [item.getsockname()[1] for item in reservations]
    attack = ("127.0.0.1", attack_port)
    control = ("::1", control_port)
    started = time.monotonic()
    before_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    with tempfile.TemporaryDirectory(prefix="sentinel-flood-") as temporary:
        work = Path(temporary)
        config = work / "config.toml"
        config.write_text(f'''mode = "dry-run"
state_dir = {json.dumps(str(work / "state"))}
metrics_bind = "127.0.0.1:{metrics_port}"
queue_capacity = 4096
max_spool_bytes = 16777216
[discovery]
enabled = false
auto_sensors = false
prompt_lockdown = false
[intel]
enabled = false
'''+"\n".join(f'''[[honeypots]]
name = "{name}"
protocol = "http"
bind = "{bind}"
max_connections = 64
max_connections_per_source = 4
max_new_connections_per_sec = 1000
max_new_connections_per_source_per_sec = 20
max_tracked_sources = 32
read_timeout_ms = 300
max_bytes = 4096
''' for name, bind in [("apache-decoy", f"127.0.0.1:{attack_port}"), ("control", f"[::1]:{control_port}")]))
        with (work / "daemon.log").open("wb") as log:
            for item in reservations:
                item.close()
            daemon = subprocess.Popen([str(binary), "--config", str(config)], cwd=work, stdout=log, stderr=subprocess.STDOUT)
            held = []
            try:
                def metrics():
                    assert daemon.poll() is None, "daemon exited during flood test"
                    with opener.open(f"http://127.0.0.1:{metrics_port}/metrics", timeout=2) as response:
                        text = response.read(16384).decode()
                    return {line.split()[0]: float(line.split()[1]) for line in text.splitlines() if line and not line.startswith("#")}

                wait_for(metrics)
                statuses = []
                response_lengths = []
                cases = [(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n", 200),
                         (b"HEAD / HTTP/1.1\r\nHost: test\r\n\r\n", 200),
                         (b"GET /not-here HTTP/1.0\r\n\r\n", 404),
                         (b"POST /login HTTP/1.1\r\nContent-Length: 0\r\n\r\n", 401),
                         (b"INVALID HTTP/1.1\r\n\r\n", 400),
                         (b"POST / HTTP/1.1\r\nContent-Length: 9999999\r\n\r\n", 413),
                         (b"GET / HTTP/1.1\r\nX: " + b"A" * 5000, 431)]
                for payload, expected in cases:
                    response = exchange(attack, payload)
                    assert response.startswith(f"HTTP/1.1 {expected}".encode()), (expected, response[:100])
                    assert APACHE in response
                    assert len(response) < 1024
                    response_lengths.append(len(response))
                    if payload.startswith(b"HEAD "):
                        assert response.endswith(b"\r\n\r\n")
                    else:
                        assert b"<address>Apache/2.2.22 (Unix)" in response
                    statuses.append(expected)
                time.sleep(1.1)
                for _ in range(4):
                    client = socket.create_connection(attack, timeout=2)
                    client.sendall(b"GET / HTTP/1.1\r\nHost:")
                    held.append(client)
                wait_for(lambda: metrics().get("sentinel_honeypot_active_connections", 0) >= 4)
                with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
                    futures = [pool.submit(exchange, attack, b"GET / HTTP/1.1\r\nHost: flood\r\n\r\n") for _ in range(args.connections)]
                    legitimate = exchange(control, b"GET / HTTP/1.1\r\nHost: control\r\n\r\n")
                    assert legitimate.startswith(b"HTTP/1.1 200") and APACHE in legitimate
                    response_lengths.append(len(legitimate))
                    replies = [future.result() for future in futures]
                for reply in replies:
                    assert not reply or APACHE in reply, "HTTP reply bypassed Apache facade"
                    assert len(reply) < 1024
                    response_lengths.append(len(reply))
                wait_for(lambda: metrics().get("sentinel_honeypot_timeouts_total", 0) >= 4)
                for client in held:
                    client.close()
                held.clear()
                time.sleep(1.1)
                for _ in range(80):
                    reply = exchange(attack, b"GET / HTTP/1.1\r\nHost: rate-check\r\n\r\n")
                    assert not reply or APACHE in reply
                    assert len(reply) < 1024
                    response_lengths.append(len(reply))
                time.sleep(1.1)
                recovered = exchange(attack, b"GET / HTTP/1.1\r\nHost: recovered\r\n\r\n")
                assert recovered.startswith(b"HTTP/1.1 200") and APACHE in recovered
                response_lengths.append(len(recovered))
                final = wait_for(lambda: (values if values.get("sentinel_honeypot_active_connections") == 0 else None) if (values := metrics()) else None)
                assert final["sentinel_honeypot_capacity_refused_total"] > 0
                assert final["sentinel_honeypot_rate_refused_total"] > 0
                assert final["sentinel_honeypot_peak_connections_sum_upper_bound"] <= 8
                assert final["sentinel_honeypot_tracked_sources"] <= 2
                assert final["sentinel_honeypot_oversized_total"] >= 2
                assert final["sentinel_honeypot_timeouts_total"] >= 4
                assert final["sentinel_audit_errors_total"] == 0
                assert final["sentinel_audit_dropped_total"] == 0
                report.update({"passed": True, "apache_statuses_tested": statuses,
                               "independent_source_served_during_flood": True, "recovered": True,
                               "response_bytes_max": max(response_lengths),
                               "flood_http_replies": sum(bool(reply) for reply in replies),
                               "metrics": final})
            finally:
                for client in held:
                    client.close()
                daemon.terminate()
                try:
                    daemon.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                    daemon.wait(timeout=5)
                assert daemon.returncode == 0, "daemon did not shut down cleanly"
        after_cpu = resource.getrusage(resource.RUSAGE_CHILDREN)
    elapsed = time.monotonic() - started
    cpu = (after_cpu.ru_utime + after_cpu.ru_stime) - (before_cpu.ru_utime + before_cpu.ru_stime)
    rss_kib = after_cpu.ru_maxrss / (1024 if sys.platform == "darwin" else 1)
    assert cpu <= max(10, elapsed * 2), "unexpected CPU cost in this fixed bounded workload"
    assert rss_kib <= 512 * 1024, "daemon exceeded the deployment unit's 512 MiB budget in this workload"
    report.update({"elapsed_seconds": round(elapsed, 3), "daemon_cpu_seconds": round(cpu, 3),
                   "daemon_peak_rss_kib": round(rss_kib), "resource_budget_scope": "this fixed local workload only; OS service CPU/memory quotas apply separately"})
    print(json.dumps(report, indent=2))
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()

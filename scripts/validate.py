#!/usr/bin/env python3
"""Bounded integration exercise. Every connection is to loopback.

Documentation-range attacker IPs exist only inside synthetic local log lines.
No password cracking tool, external target, real credential, or root is needed.
"""
import argparse
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def reserve_ports(count):
    # Hold reservations together so the OS cannot hand us the same port twice.
    sockets = []
    try:
        for _ in range(count):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
        return sockets
    except BaseException:
        for sock in sockets:
            sock.close()
        raise


def request(port, payload):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.settimeout(3)
        sock.sendall(payload)
        response = bytearray()
        while True:
            try:
                part = sock.recv(4096)
            except ConnectionResetError:
                break
            if not part:
                break
            response.extend(part)
            assert len(response) <= 4096, "unbounded decoy response"
        return bytes(response)


def wait_until(check, deadline=15):
    end = time.monotonic() + deadline
    last = None
    while time.monotonic() < end:
        try:
            result = check()
            if result:
                return result
        except (OSError, ValueError, AssertionError) as exc:
            last = exc
        time.sleep(0.05)
    raise AssertionError(f"condition did not arrive: {last}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--attempts", type=int, default=1000)
    parser.add_argument("--queue-capacity", type=int, default=16384)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    assert 50 <= args.attempts <= 100000, "attempts must be 50..100000"
    assert 1 <= args.queue_capacity <= 65536, "queue capacity must be 1..65536"
    daemon = args.bin_dir.resolve() / "sentineld"
    ctl = args.bin_dir.resolve() / "sentinelctl"
    assert daemon.exists() and ctl.exists(), "run cargo build --workspace first"
    started = time.monotonic()
    checks = []
    with tempfile.TemporaryDirectory(prefix="sentineld-validation-") as temporary:
        work = Path(temporary)
        state = work / "state"
        log = work / "auth.log"
        log.touch()
        reserved = reserve_ports(3)
        web, banner, metrics = [sock.getsockname()[1] for sock in reserved]
        cfg = work / "config.toml"
        cfg.write_text(f'''mode = "dry-run"
state_dir = {json.dumps(str(state))}
metrics_bind = "127.0.0.1:{metrics}"
allowlist = ["198.51.100.5/32"]
queue_capacity = {args.queue_capacity}
max_spool_bytes = {max(67108864, args.attempts * 4096)}
[[sensors]]
kind = "file_tail"
path = {json.dumps(str(log))}
parser = "ssh"
from_start = true
[[honeypots]]
name = "validation-web"
protocol = "http"
bind = "127.0.0.1:{web}"
read_timeout_ms = 300
max_bytes = 4096
max_connections = 32
[[honeypots]]
name = "validation-banner"
protocol = "banner"
bind = "127.0.0.1:{banner}"
read_timeout_ms = 300
max_bytes = 4096
''')
        with (work / "daemon.log").open("w+") as output:
            for sock in reserved:
                sock.close()
            proc = subprocess.Popen([str(daemon), "--config", str(cfg)], cwd=ROOT, stdout=output, stderr=output)
            try:
                def metric_text():
                    assert proc.poll() is None, "daemon exited during validation"
                    with urllib.request.urlopen(f"http://127.0.0.1:{metrics}/metrics", timeout=1) as response:
                        return response.read(16384).decode()
                wait_until(metric_text)
                checks.append("daemon readiness and loopback metrics")

                secret = "SENTINEL_TEST_SECRET_NEVER_RETAIN_0123456789"
                body = f"username=synthetic&password={secret}".encode()
                payload = (f"POST /login?token={secret} HTTP/1.1\r\nHost: localhost\r\n"
                           f"Authorization: Bearer {secret}\r\nCookie: session={secret}\r\n"
                           f"User-Agent: curl/{secret}\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
                # Bounded concurrent credential-attempt traffic against our decoy.
                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    statuses = list(pool.map(lambda _: request(web, payload).split(b"\r\n", 1)[0], range(80)))
                assert all(b"401" in status for status in statuses), statuses[:5]
                checks.append("80 concurrent synthetic login attempts rejected")

                exploit = request(web, b"GET /.env HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 192.0.2.99\r\n\r\n")
                assert b"404" in exploit.split(b"\r\n")[0]
                oversized = request(web, b"GET / HTTP/1.1\r\nX: " + b"A" * 5000)
                assert b"431" in oversized.split(b"\r\n")[0]
                with socket.create_connection(("127.0.0.1", web), timeout=2) as sock:
                    sock.sendall(b"GET / HTTP/1.1\r\nHost:")
                    sock.settimeout(2)
                    assert sock.recv(1) == b"", "slow client not closed by deadline"
                with socket.create_connection(("127.0.0.1", banner), timeout=2) as sock:
                    assert sock.recv(256).startswith(b"SSH-2.0-")
                    sock.sendall((secret + "\r\n").encode())
                checks.append("exploit route, proxy spoof, oversized header, slow client and banner exercised")
                wait_until(lambda: "sentinel_audit_queue_depth 0\n" in metric_text(), deadline=15)

                # Only local log files carry these TEST-NET sources. None is dialed.
                with log.open("a") as source:
                    for index in range(args.attempts):
                        src = "198.51.100.5" if index % 3 == 0 else "192.0.2.44"
                        source.write(f"Nov 30 00:00:00 lab sshd[42]: Failed password for invalid user test{index % 12} from {src} port 40000 ssh2\n")
                    source.flush()
                    os.fsync(source.fileno())

                def drained():
                    text = metric_text()
                    values = {line.split()[0]: float(line.split()[1]) for line in text.splitlines() if line and not line.startswith("#")}
                    return values.get("sentinel_events_total", 0) + values.get("sentinel_honeypot_events_dropped_total", 0) >= args.attempts + 84
                wait_until(drained, deadline=max(30, args.attempts / 200))
                wait_until(lambda: "sentinel_audit_queue_depth 0\n" in metric_text(), deadline=max(30, args.attempts / 200))
                measurements = {line.split()[0]: float(line.split()[1]) for line in metric_text().splitlines() if line and not line.startswith("#")}
                for counter in ["sentinel_audit_errors_total", "sentinel_enforcement_errors_total"]:
                    assert measurements.get(counter) == 0, f"unexpected {counter}: {measurements.get(counter)}"
                # Queue pressure is allowed to drop evidence, but it must be explicit
                # and accurately accounted for, never silently called retained.
                dropped_records = int(measurements["sentinel_audit_dropped_total"])
                dropped_honeypot_events = int(measurements["sentinel_honeypot_events_dropped_total"])
                checks.append(f"{args.attempts} synthetic SSH failures drained without stalling")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                if proc.returncode != 0:
                    output.seek(0)
                    raise AssertionError(f"daemon exit={proc.returncode}\n{output.read()[-8000:]}")

        audit = state / "audit.jsonl"
        text = audit.read_text()
        assert secret not in text, "submitted secret leaked into audit"
        records = [json.loads(line)["payload"] for line in text.splitlines()]
        events = [row for row in records if row.get("type") == "event"]
        assert len(events) + dropped_records + dropped_honeypot_events == args.attempts + 84, "missing event evidence without an overload count"
        actions = [row for row in events if row["decision"]["action"] == "would_block"]
        assert any(row["decision"]["target"] == "192.0.2.44" for row in actions), "brute force never reached would_block"
        assert not any(row["decision"]["target"] == "198.51.100.5" for row in actions), "allowlist was blocked"
        assert all(row["event"]["src"] == "127.0.0.1" for row in events if str(row["event"]["sensor"]).startswith("honeypot:")), "forwarded header forged honeypot source"
        checks.extend(["SSH brute-force threshold produced would_block", "allowlist and loopback protected", "all submitted secrets absent from audit"])
        subprocess.run([str(ctl), "verify-audit", str(audit)], check=True, capture_output=True, text=True)
        checks.append("audit hash chain verified")
        # Alter evidence and demand failure from the verifier.
        damaged = work / "tampered.jsonl"
        damaged.write_text(text.replace('"type":"event"', '"type":"altered"', 1))
        result = subprocess.run([str(ctl), "verify-audit", str(damaged)], capture_output=True)
        assert result.returncode != 0, "tampered audit accepted"
        checks.append("tampered audit rejected")
        mining = subprocess.run([str(ctl), "mine", str(audit)], check=True, capture_output=True, text=True)
        assert "192.0.2.44" in mining.stdout, "mining did not report attacker source"
        checks.append("mining report grouped observed sources")
    report = {"passed": True, "attempts": args.attempts, "queue_capacity": args.queue_capacity, "retained_events": len(events), "overload_dropped_records": dropped_records, "overload_dropped_honeypot_events": dropped_honeypot_events, "elapsed_seconds": round(time.monotonic() - started, 2), "checks": checks,
              "scope": "loopback decoy traffic and local synthetic logs; no live kernel firewall or live SynapCores"}
    encoded = json.dumps(report, indent=2) + "\n"
    print(encoded)
    if args.output:
        args.output.write_text(encoded)


if __name__ == "__main__":
    main()

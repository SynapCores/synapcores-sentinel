#!/usr/bin/env python3
"""Exercise first-run setup, read-only host discovery and live activity reports.

All traffic targets this test's loopback decoy. Public feeds, model inference and
fleet connections are disabled in its temporary runtime configuration. Approval
is deliberately rejected; no host lockdown action is authorized by this test.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[1]
PROTECTED = [
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d/00-sentineld.conf",
    "/etc/sysctl.d/60-sentineld.conf",
    "/proc/sys/net/ipv4/conf/all/accept_redirects",
    "/proc/sys/net/ipv4/conf/default/accept_redirects",
    "/proc/sys/net/ipv4/conf/all/send_redirects",
    "/proc/sys/net/ipv4/conf/default/send_redirects",
    "/proc/sys/net/ipv4/tcp_syncookies",
]


def host_snapshot():
    result = {}
    for name in PROTECTED:
        path = Path(name)
        try:
            metadata = path.stat()
            data = path.read_bytes()
            result[name] = (hashlib.sha256(data).hexdigest(), metadata.st_mode & 0o777, metadata.st_uid)
        except FileNotFoundError:
            result[name] = None
        except PermissionError:
            result[name] = "unavailable"
    return result


def wait_for(check, seconds=30):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            value = check()
            if value:
                return value
        except (OSError, ValueError) as error:
            last = type(error).__name__
        time.sleep(0.05)
    raise RuntimeError("condition did not arrive: " + str(last))


def reserve_ports():
    sockets = []
    for _ in range(2):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        sockets.append(listener)
    return sockets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    bins = args.bin_dir.resolve()
    daemon, ctl = bins / "sentineld", bins / "sentinelctl"
    assert daemon.is_file() and ctl.is_file(), "build workspace binaries first"
    before = host_snapshot()
    checks = []
    # Do not inherit credentials that could connect the test to an operator's
    # existing SynapCores instance through automatic setup environment variables.
    environment = {key: value for key, value in os.environ.items() if not key.startswith("SENTINEL_SYNAPCORES_")}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory(prefix="sentinel-onboarding-") as temporary:
        work = Path(temporary)
        setup = subprocess.run([str(ctl), "setup", "--state-dir", str(work / "setup"), "--no-prompt"],
                               capture_output=True, text=True, env=environment, timeout=40)
        assert setup.returncode == 0, "first-run setup failed: " + setup.stderr[-1000:]
        setup_result = json.loads(setup.stdout)
        generated = Path(setup_result["config"])
        assert generated.is_file() and generated.stat().st_mode & 0o077 == 0
        assert (generated.parent / "environment.json").is_file()
        assert (generated.parent / "lockdown-plan.json").is_file()
        checks.append("fresh setup generated a private configuration, environment profile and reviewable plan")

        state = work / "runtime"
        state.mkdir(mode=0o700)
        ports = reserve_ports()
        metrics, decoy = [listener.getsockname()[1] for listener in ports]
        (state / "config.toml").write_text(f'''mode = "dry-run"
state_dir = {json.dumps(str(state))}
metrics_bind = "127.0.0.1:{metrics}"
[intel]
enabled = false
[discovery]
enabled = true
auto_sensors = false
prompt_lockdown = true
[reporting]
enabled = true
max_recent = 32
export_interval_secs = 5
[[honeypots]]
name = "onboarding"
protocol = "http"
bind = "127.0.0.1:{decoy}"
''')
        (state / "config.toml").chmod(0o600)
        for listener in ports:
            listener.close()
        with (work / "daemon.log").open("w+") as log:
            process = subprocess.Popen([str(daemon), "--state-dir", str(state), "--no-prompt"],
                                       env=environment, cwd=ROOT, stdout=log, stderr=log)
            try:
                def read(path):
                    assert process.poll() is None, "daemon exited"
                    with opener.open(f"http://127.0.0.1:{metrics}" + path, timeout=2) as response:
                        body = response.read(1048577)
                        assert len(body) <= 1048576
                        return response.headers, body
                wait_for(lambda: read("/healthz")[1])
                profile = json.loads((state / "environment.json").read_text())
                plan = json.loads((state / "lockdown-plan.json").read_text())
                assert profile["os"] and profile["fingerprint"]
                assert plan["status"] in ("pending_approval", "review_only")
                assert not list((state / "lockdown-backups").glob("*.json"))
                checks.append("actual daemon discovered the host and kept lockdown pending without interactive approval")

                marker = "ONBOARDING_FAKE_PASSWORD_NEVER_RETAIN"
                request = urllib.request.Request(f"http://127.0.0.1:{decoy}/login?token={marker}",
                    data=("username=synthetic&password=" + marker).encode())
                try:
                    opener.open(request, timeout=2)
                    raise AssertionError("decoy accepted login")
                except urllib.error.HTTPError as error:
                    assert error.code == 401
                def event_seen():
                    _, body = read("/api/report")
                    value = json.loads(body)
                    return value if value["events"] >= 1 else None
                summary = wait_for(event_seen)
                assert any(sensor["events"] >= 1 for sensor in summary["sensors"])
                headers, html = read("/report")
                assert b"SynapCores Sentinel | Activity" in html
                assert b'alt="SynapCores logo"' in html
                assert b'src="data:image/png;base64,' in html
                assert "img-src data:" in headers["Content-Security-Policy"]
                assert "default-src 'none'" in headers["Content-Security-Policy"]
                assert marker.encode() not in html
                assert marker not in json.dumps(summary)
                checks.append("live JSON and escaped HTML report showed sensor activity without submitted credentials")

                with socket.create_connection(("127.0.0.1", metrics), timeout=2) as connection:
                    connection.sendall(b"GET /api/report HTTP/1.1\r\nHost: attacker.example\r\nConnection: close\r\n\r\n")
                    reply = connection.recv(1024)
                assert b"403" in reply.split(b"\r\n", 1)[0], "report allowed a DNS-rebinding Host"
                checks.append("attacker Host was refused by the report server")

                wait_for(lambda: (state / "reports/activity.html").is_file() and json.loads((state / "reports/activity.json").read_text())["events"] >= 1)
                checks.append("periodic private JSON and standalone HTML exports were written")
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                if process.returncode:
                    log.seek(0)
                    raise AssertionError("daemon failed: " + log.read()[-3000:])

        shown = subprocess.run([str(ctl), "lockdown", "show", "--plan", str(state / "lockdown-plan.json")],
                               check=True, capture_output=True, text=True, timeout=10)
        assert plan["id"] in shown.stdout
        refused = subprocess.run([str(ctl), "lockdown", "apply", "--plan", str(state / "lockdown-plan.json"), "--approve", "WRONG"],
                                 capture_output=True, text=True, timeout=10)
        assert refused.returncode != 0, "incorrect lockdown approval accepted"
        subprocess.run([str(ctl), "verify-audit", str(state / "audit.jsonl")], check=True, capture_output=True, timeout=10)
        subprocess.run([str(ctl), "report", str(state / "audit.jsonl"), "--output", str(work / "offline-report")],
                       check=True, capture_output=True, timeout=10)
        assert (work / "offline-report/activity.html").is_file()
        checks.append("review, rejected approval, audit verification and offline report CLI passed")
    assert host_snapshot() == before, "read-only onboarding changed protected host settings"
    checks.append("host SSH files, sysctl files and inspected kernel values remained unchanged")
    result = {"passed": True, "checks": checks, "os": profile["os"], "distribution": profile["distribution"],
              "lockdown_status": plan["status"], "scope": "Temporary setup/configuration, real read-only local discovery and loopback report/decoy traffic. No host hardening, public feed fetch, model inference or fleet connection."}
    encoded = json.dumps(result, indent=2) + "\n"
    print(encoded)
    if args.output:
        args.output.write_text(encoded)


if __name__ == "__main__":
    main()

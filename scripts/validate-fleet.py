#!/usr/bin/env python3
"""Actual daemon fleet acceptance: one mTLS hub and two independent agents.

Everything uses temporary state, fresh local certificates and loopback. All
processes, certificates and private keys are removed after the exercise.
"""
import argparse
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def reserve_ports(count):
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


def stop(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def wait_for(check, timeout=30):
    until = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < until:
        try:
            answer = check()
            if answer:
                return answer
        except (OSError, ValueError, KeyError, urllib.error.URLError) as error:
            last_error = type(error).__name__ + ": " + str(error)[:250]
        time.sleep(0.1)
    raise AssertionError("fleet acceptance condition exceeded deadline: " + str(last_error))


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list):
        return "[" + ",".join(toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(key + "=" + toml_value(item) for key, item in value.items() if item is not None) + "}"
    raise TypeError(type(value).__name__)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/debug"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    daemon = args.bin_dir.resolve() / "sentineld"
    ctl = args.bin_dir.resolve() / "sentinelctl"
    assert daemon.is_file() and ctl.is_file(), "build the workspace first"
    started = time.monotonic()
    report = {"passed": False, "scope": "Actual hub and two agent daemons over loopback mutual TLS; dry-run host policy; no external target or physical TPM."}
    processes = {}
    with tempfile.TemporaryDirectory(prefix="sentinel-fleet-e2e-") as temporary:
        root = Path(temporary)
        pki = root / "pki"
        subprocess.run([str(ctl), "fleet", "provision", str(pki), "--compat-mode", "--hosts", "agent-a,agent-b", "--hub-name", "localhost", "--days", "1"],
                       capture_output=True, check=True, timeout=30)
        reservations = reserve_ports(6)
        hub_port, hub_metrics, a_metrics, b_metrics, a_decoy, b_decoy = [sock.getsockname()[1] for sock in reservations]
        origin = f"https://127.0.0.1:{hub_port}"
        configs = {}
        profiles = {}
        admin_context = ssl.create_default_context(cafile=str(pki / "ca.pem"))
        # Deliberately exercise the legacy Python/OpenSSL client, including on
        # systems whose OpenSSL defaults now include hybrid KEX.
        admin_context.set_ecdh_curve("prime256v1")
        admin_context.load_cert_chain(str(pki / "admin.cert.pem"), str(pki / "admin.key.pem"))
        admin = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=admin_context))
        local = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def fleet_call(path, body=None, opener=admin):
            request = urllib.request.Request(origin + path,
                data=None if body is None else json.dumps(body).encode(),
                headers={} if body is None else {"Content-Type": "application/json"})
            with opener.open(request, timeout=3) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
            assert len(raw) <= 2 * 1024 * 1024
            result = json.loads(raw)
            assert not result.get("error")
            return result["data"]

        def metrics(port):
            host={hub_metrics:"hub", a_metrics:"agent-a", b_metrics:"agent-b"}[port]
            process=processes.get(host)
            if process is not None and process.poll() is not None:
                detail=(root/("process-"+host+".log")).read_text()[-2000:]
                raise AssertionError(f"{host} daemon exited with {process.returncode}: {detail}")
            with local.open(f"http://127.0.0.1:{port}/metrics", timeout=1) as response:
                return response.read(16384).decode()

        def source_records(host):
            path = root / ("state-" + host) / "audit.jsonl"
            return [json.loads(line) for line in path.read_text().splitlines()]

        def status():
            return fleet_call("/v1/fleet/status")

        def all_forwarded():
            current = status()
            counts = {row["host_id"]: row["records"] for row in current["hosts"]}
            report["replay_progress"] = {host: {"remote": counts.get(host), "local": len(source_records(host))} for host in ("agent-a", "agent-b")}
            return all(counts.get(host) == len(source_records(host)) for host in ("agent-a", "agent-b"))

        for host, metrics_port, decoy_port in [("hub", hub_metrics, None), ("agent-a", a_metrics, a_decoy), ("agent-b", b_metrics, b_decoy), ("admin", 0, None)]:
            fleet = json.loads((pki / (host + ".fleet.json")).read_text())
            if host == "hub":
                # Only this disposable compatibility hub permits classical KEX.
                # The Rust agents still require hybrid. Provisioning defaults
                # and the independent strict-fleet test stay unchanged.
                assert fleet["pqc"]["compat_mode"] and fleet["pqc"]["hybrid_required"]
                fleet["pqc"]["hybrid_required"] = False
            fleet["bind"] = f"127.0.0.1:{hub_port}"
            fleet["hub_url"] = origin
            fleet["interval_secs"] = 1
            fleet["heartbeat_secs"] = 1
            fleet["allow_auto_block"] = True
            profiles[host] = fleet
            config = root / (host + ".toml")
            lines = ["mode = \"dry-run\"", "state_dir = " + json.dumps(str(root / ("state-" + host))),
                     f'metrics_bind = "127.0.0.1:{metrics_port}"', "max_spool_bytes = 16777216", "queue_capacity = 4096",
                     'allowlist = ["198.51.100.123/32"]' if host == "agent-b" else "allowlist = []",
                     "[discovery]", "enabled = false", "auto_sensors = false", "prompt_lockdown = false",
                     "[reporting]", "enabled = true", "export_interval_secs = 5"]
            if decoy_port is not None:
                log = root / (host + ".log")
                log.touch()
                lines += ["[[sensors]]", 'kind = "file_tail"', "path = " + json.dumps(str(log)), 'parser = "ssh"', "from_start = true",
                          "[[honeypots]]", "name = " + json.dumps(host + "-decoy"), 'protocol = "http"', f'bind = "127.0.0.1:{decoy_port}"']
            lines += ["[fleet]"] + [key + " = " + toml_value(value) for key, value in fleet.items() if value is not None]
            config.write_text("\n".join(lines) + "\n")
            config.chmod(0o600)
            configs[host] = config
        for sock in reservations:
            sock.close()

        logs = {}
        def start(host):
            if host not in logs:
                logs[host] = (root / ("process-" + host + ".log")).open("wb")
            proc = subprocess.Popen([str(daemon), "--config", str(configs[host])], stdout=logs[host], stderr=subprocess.STDOUT)
            processes[host] = proc
            return proc

        def append_failures(host, source, count):
            with (root / (host + ".log")).open("a") as target:
                for _ in range(count):
                    target.write(f"Nov 30 00:00:00 fleet-test sshd[42]: Failed password for invalid user synthetic from {source} port 40000 ssh2\n")

        try:
            start("hub")
            wait_for(lambda: metrics(hub_metrics))
            start("agent-a")
            start("agent-b")
            wait_for(lambda: metrics(a_metrics))
            wait_for(lambda: metrics(b_metrics))
            for host in ("agent-a", "agent-b"):
                append_failures(host, "192.0.2.66", 5)
                append_failures(host, "198.51.100.123", 1)
            wait_for(lambda: all(any(row["payload"].get("type") == "event" and row["payload"]["event"].get("src") == "198.51.100.123" for row in source_records(host)) for host in ("agent-a", "agent-b")))
            wait_for(all_forwarded)
            wait_for(lambda: len(fleet_call("/v1/fleet/recommendations")) >= 1)
            assert any(len(row["recommendation"]["evidence_hosts"]) == 2 for row in fleet_call("/v1/fleet/recommendations"))
            report["two_host_quorum"] = True
            subprocess.run([str(ctl), "fleet", "recommend", "198.51.100.123", "--config", str(configs["admin"]), "--ttl-secs", "60", "--reason", "Synthetic fleet acceptance check"],
                           capture_output=True, check=True, timeout=15)
            wait_for(lambda: any(row["payload"].get("type") == "fleet_decision" and row["payload"]["decision"].get("target") == "198.51.100.123" for row in source_records("agent-a")))
            a_decisions = [row["payload"]["decision"] for row in source_records("agent-a") if row["payload"].get("type") == "fleet_decision"]
            assert any(row["target"] == "198.51.100.123" and row["action"] == "would_block" for row in a_decisions)
            wait_for(lambda: any(row["payload"].get("type") == "fleet_recommendation" and row["payload"].get("target") == "198.51.100.123" for row in source_records("agent-b")))
            assert not any(row["payload"].get("decision", {}).get("target") == "198.51.100.123" and row["payload"]["decision"].get("action") in ("block", "would_block") for row in source_records("agent-b"))
            report["local_verified_evidence_and_allowlist_gates"] = True
            agent_context = ssl.create_default_context(cafile=str(pki / "ca.pem"))
            agent_context.set_ecdh_curve("prime256v1")
            agent_context.load_cert_chain(str(pki / "agent-a.cert.pem"), str(pki / "agent-a.key.pem"))
            agent_http = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=agent_context))
            try:
                fleet_call("/v1/fleet/status", opener=agent_http)
                raise AssertionError("agent certificate read administrator status")
            except urllib.error.HTTPError as error:
                assert error.code == 403
            try:
                fleet_call("/v1/fleet/records", {"host_id": "agent-b", "records": [source_records("agent-a")[0]]}, opener=agent_http)
                raise AssertionError("agent forged a different host identity")
            except urllib.error.HTTPError as error:
                assert error.code == 409
            report["certificate_role_and_host_spoof_guards"] = True
            wait_for(all_forwarded)
            stop(processes["hub"])
            append_failures("agent-a", "203.0.113.55", 3)
            wait_for(lambda: len([row for row in source_records("agent-a") if row["payload"].get("event", {}).get("src") == "203.0.113.55"]) == 3)
            stop(processes["agent-a"])
            start("agent-a")
            wait_for(lambda: metrics(a_metrics))
            append_failures("agent-a", "203.0.113.56", 2)
            wait_for(lambda: len([row for row in source_records("agent-a") if row["payload"].get("event", {}).get("src") == "203.0.113.56"]) == 2)
            start("hub")
            wait_for(lambda: metrics(hub_metrics))
            wait_for(all_forwarded, timeout=45)
            def exact_replay_snapshots():
                snapshots = {}
                for host in ("agent-a", "agent-b"):
                    # A recommendation received after an upload can append a
                    # local decision while the hub is catching up. Compare one
                    # stable local snapshot with the complete remote journal;
                    # count equality followed by an unrelated live read races.
                    before = source_records(host)
                    remote = root / "state-hub/fleet-hub/hosts" / host / "audit.jsonl"
                    remote_rows = [json.loads(line) for line in remote.read_text().splitlines()]
                    after = source_records(host)
                    before_ids = [row["id"] for row in before]
                    remote_ids = [row["id"] for row in remote_rows]
                    after_ids = [row["id"] for row in after]
                    if before_ids != after_ids or remote_ids != after_ids:
                        return False
                    assert len(set(remote_ids)) == len(remote_ids)
                    snapshots[host] = remote_rows
                return snapshots

            replayed = wait_for(exact_replay_snapshots, timeout=45)
            final = status()
            for host in ("agent-a", "agent-b"):
                remote = root / "state-hub/fleet-hub/hosts" / host / "audit.jsonl"
                remote_rows = replayed[host]
                assert len({row["id"] for row in remote_rows}) == len(remote_rows)
                subprocess.run([str(ctl), "verify-audit", str(remote)], capture_output=True, check=True, timeout=10)
            report["offline_restart_recovery_exact_ids"] = True
            report["remote_anchor_records"] = len((root / "state-hub/fleet-hub/anchors/audit.jsonl").read_text().splitlines())
            assert report["remote_anchor_records"] > 0
            def updated_dashboard():
                with local.open(f"http://127.0.0.1:{hub_metrics}/api/report", timeout=2) as response:
                    snapshot = json.loads(response.read(2 * 1024 * 1024))
                peers = (snapshot["components"].get("fleet_tls") or {}).get("peers") or {}
                if all(h in peers for h in ("admin", "agent-a", "agent-b")):
                    return snapshot

            dashboard = wait_for(updated_dashboard)
            assert "fleet_hub" in dashboard["components"]
            tls = dashboard["components"]["fleet_tls"]
            assert tls["downgrades"] > 0
            assert tls["peers"]["admin"]["finding"] == "pq_downgrade"
            assert all(tls["peers"][h]["hybrid"] for h in ("agent-a", "agent-b"))
            report["compat_downgrade_visible"] = True
            report["fleet_report_visible"] = True
            report["hosts"] = [{"host_id": row["host_id"], "records": row["records"], "stale": row["stale"]} for row in final["hosts"]]
            report["passed"] = True
        finally:
            if not report["passed"]:
                report["process_diagnostics"] = {host: (root / ("process-"+host+".log")).read_text()[-2500:] for host in processes}
                print(json.dumps(report, indent=2))
            for proc in processes.values():
                stop(proc)
            for handle in logs.values():
                handle.close()
            report["processes_stopped"] = all(proc.poll() is not None for proc in processes.values())
    report["elapsed_seconds"] = round(time.monotonic() - started, 2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

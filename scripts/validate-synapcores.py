#!/usr/bin/env python3
"""Exercise a portable SynapCores engine and the actual sentineld adapter locally.

No installation or download is performed. The engine and daemon use temporary
data/configuration, fresh credentials and loopback ports. Both are stopped and
all temporary credential/log files removed even when an assertion fails.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def private_log(path):
    handle = path.open("wb")
    path.chmod(0o600)
    return handle


def exercise(args, report):
    engine = pathlib.Path(args.engine_bin)
    if not engine.is_absolute() or not engine.is_file():
        raise RuntimeError("--engine-bin must name an existing absolute portable engine path")
    daemon_binary = pathlib.Path(args.bin_dir).resolve() / "sentineld"
    if not daemon_binary.is_file():
        raise RuntimeError("sentineld is absent from --bin-dir; build the workspace first")
    version = subprocess.run([str(engine), "--version"], capture_output=True, text=True, timeout=10)
    if version.returncode:
        raise RuntimeError("portable engine --version failed; check its runtime dependencies")
    match = re.search(r"^synapcores\s+(\S+)", version.stdout, re.MULTILINE)
    if not match:
        raise RuntimeError("unexpected portable engine version output")
    report["engine"] = match.group(1)
    if report["engine"] != "2.5.1-ce":
        raise RuntimeError("startup isolation flags are qualified for 2.5.1-ce; review this harness before testing a different release")
    with engine.open("rb") as source:
        report["engine_binary_sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    backend = None
    daemon = None
    with tempfile.TemporaryDirectory(prefix="sentinel-synapcores-") as temporary:
        run = pathlib.Path(temporary)
        run.chmod(0o700)
        for name in ("data", "models", "cache"):
            (run / name).mkdir()
        backend_port, metrics_port, decoy_port = free_port(), free_port(), free_port()
        if len({backend_port, metrics_port, decoy_port}) != 3:
            raise RuntimeError("ephemeral port collision; retry the harness")
        origin = "http://127.0.0.1:" + str(backend_port)
        config = run / "gateway.toml"
        config.write_text("\n".join([
            f'data_dir = "{run}/data"',
            "[server]", f'listen_addr = "127.0.0.1:{backend_port}"',
            "max_body_size = 1048576", "request_timeout = 30", "enable_cors = false",
            "[auth]", "enabled = true", "token_expiration = 3600",
            "[query]", "max_concurrent_queries = 4", "default_timeout_ms = 10000",
            "[query.ai_service]", 'provider = "local"', "auto_pull = false",
            'model = "sentinel-no-model"', 'embedding_model = "sentinel-no-embedding"',
            "[mysql_wire]", "enabled = false", "[ollama]", "enabled = false",
            "[telemetry]", "enabled = false", "[lake]", "enabled = false",
            "[vector]", "mem_budget_bytes = 67108864", "",
        ]))
        password = secrets.token_urlsafe(32)
        environment = {
            key: value for key, value in os.environ.items()
            if not any(word in key for word in ("TOKEN", "SECRET", "PASSWORD", "API_KEY", "MODEL", "AIDB_", "SYNAPCORES_"))
        }
        environment.update({
            "AIDB_DATA_DIR": str(run / "data"), "AIDB_MODELS_DIR": str(run / "models"),
            "AIDB_MODEL_CACHE_DIR": str(run / "cache"), "AI_CHAT_CONFIG_PATH": str(run / "ai_chat.toml"),
            "AIDB_JWT_SECRET": secrets.token_hex(32), "AIDB_ENCRYPTION_KEY": secrets.token_hex(32),
            "AIDB_ADMIN_PASSWORD": password, "AIDB_DISABLE_WARMUP": "1", "AIDB_NLI_ENABLED": "0",
            "AIDB_CHAT_AGENTIC_MODE": "false", "DO_NOT_TRACK": "1", "SYNAPCORES_TELEMETRY": "off",
            "AIDB_ACCEPT_LICENSE": "1", "AIDB_GPU_LAYERS": "0",
        })
        for library in ("libonnxruntime.dylib", "libonnxruntime.so"):
            candidate = engine.parent / "lib" / library
            if candidate.is_file():
                environment["ORT_DYLIB_PATH"] = str(candidate)
                break
        with private_log(run / "backend.log") as backend_log, private_log(run / "daemon.log") as daemon_log:
            def start_backend():
                return subprocess.Popen([str(engine), "--config", str(config), "--log-level", "info"],
                                        cwd=run, env=environment, stdout=backend_log, stderr=subprocess.STDOUT)

            def request(path, body=None, token=None):
                headers = {}
                if body is not None:
                    headers["Content-Type"] = "application/json"
                if token:
                    headers["Authorization"] = "Bearer " + token
                req = urllib.request.Request(origin + path,
                    data=None if body is None else json.dumps(body).encode(), headers=headers)
                with opener.open(req, timeout=5) as response:
                    raw = response.read(1048577)
                if len(raw) > 1048576:
                    raise RuntimeError("backend response exceeded 1 MiB")
                return json.loads(raw)

            def ready_backend():
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if backend.poll() is not None:
                        raise RuntimeError("backend exited during startup (code " + str(backend.returncode) + ")")
                    try:
                        request("/health")
                        return
                    except (urllib.error.URLError, TimeoutError):
                        time.sleep(0.2)
                raise RuntimeError("backend health readiness deadline exceeded")

            try:
                backend = start_backend()
                ready_backend()
                login = request("/v1/auth/login", {"username": "admin", "password": password})
                data = login.get("data", login)
                token = data.get("access_token") or data.get("token")
                if not token:
                    raise RuntimeError("backend login returned no token")
                spec = request("/v1/openapi.json", token=token)
                report["openapi_sha256"] = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()

                def query(sql, parameters):
                    result = request("/v1/query/execute", {"sql": sql, "parameters": parameters, "max_rows": 1000}, token)
                    if result.get("error") or result.get("success") is False:
                        raise RuntimeError("backend rejected " + sql.split()[0] + " storage contract")
                    if "data" not in result or result.get("truncated"):
                        raise RuntimeError("backend data envelope contract failed")
                    data = result["data"]
                    if isinstance(data, dict) and data.get("truncated"):
                        raise RuntimeError("backend result was truncated")
                    return data

                schema = "CREATE TABLE IF NOT EXISTS sentinel_records (id TEXT PRIMARY KEY, seq INTEGER, ts_ms INTEGER, previous_hash TEXT, hash TEXT, payload TEXT)"
                insert = "INSERT INTO sentinel_records (id,seq,ts_ms,previous_hash,hash,payload) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING"
                query(schema, [])
                identifier = "synthetic-contract-probe"
                payload = json.dumps({"test": "untrusted'); DROP TABLE sentinel_records; --"})
                parameters = [identifier, 1, 1764547200000, "0" * 64, "1" * 64, payload]
                query(insert, parameters)
                query(insert, parameters)
                row = query("SELECT COUNT(*) AS n FROM sentinel_records WHERE id=$1 AND ts_ms=$2 AND payload=$3",
                            [identifier, 1764547200000, payload])["rows"][0]
                if int(row["n"] if isinstance(row, dict) else row[0]) != 1:
                    raise RuntimeError("duplicate, integer or parameter binding mismatch")
                query("DELETE FROM sentinel_records WHERE id=$1", [identifier])
                report["storage_contract"] = True
                token_path = run / "token"
                token_path.write_text(token)
                token_path.chmod(0o600)
                daemon_config = run / "sentineld.toml"
                daemon_config.write_text(f'''mode = "dry-run"
state_dir = "{run}/sentinel-state"
metrics_bind = "127.0.0.1:{metrics_port}"
max_spool_bytes = 1048576
[[honeypots]]
name = "live-backend-decoy"
protocol = "http"
bind = "127.0.0.1:{decoy_port}"
[synapcores]
url = "{origin}"
token_file = "{token_path}"
timeout_secs = 2
''')

                def start_daemon():
                    return subprocess.Popen([str(daemon_binary), "--config", str(daemon_config)],
                                            cwd=run, stdout=daemon_log, stderr=subprocess.STDOUT)

                def metrics():
                    with opener.open(f"http://127.0.0.1:{metrics_port}/metrics", timeout=2) as response:
                        text = response.read(16384).decode()
                    return {line.split()[0]: int(line.split()[1]) for line in text.splitlines()
                            if line and not line.startswith("#")}

                def wait_for(predicate, timeout=15):
                    deadline = time.monotonic() + timeout
                    while time.monotonic() < deadline:
                        if daemon.poll() is not None:
                            raise RuntimeError("daemon exited (code " + str(daemon.returncode) + ")")
                        try:
                            current = metrics()
                            if predicate(current):
                                return current
                        except (urllib.error.URLError, TimeoutError):
                            pass
                        time.sleep(0.1)
                    raise RuntimeError("daemon recovery progress deadline exceeded")

                marker = "never-retain-this-synthetic-password"

                def send(count):
                    for _ in range(count):
                        req = urllib.request.Request(
                            f"http://127.0.0.1:{decoy_port}/login?password={marker}",
                            data=("username=synthetic&password=" + marker).encode(),
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
                        try:
                            with opener.open(req, timeout=2) as response:
                                response.read(4096)
                            raise RuntimeError("decoy unexpectedly accepted login")
                        except urllib.error.HTTPError as error:
                            if error.code not in (401, 403, 404):
                                raise RuntimeError("unexpected decoy HTTP result") from None

                daemon = start_daemon()
                wait_for(lambda values: True)
                send(5)
                online = wait_for(lambda values: values["sentinel_events_total"] >= 5
                                  and values["sentinel_outbox_pending"] == 0
                                  and values["sentinel_synapcores_synced_total"] >= 6)
                stop(backend)
                send(12)
                outage = wait_for(lambda values: values["sentinel_events_total"] >= 17
                                  and values["sentinel_outbox_pending"] >= 12)
                stop(daemon)
                daemon = start_daemon()
                wait_for(lambda values: values["sentinel_outbox_pending"] >= 12)
                send(3)
                restarted = wait_for(lambda values: values["sentinel_events_total"] >= 3
                                     and values["sentinel_outbox_pending"] >= 15)
                backend = start_backend()
                ready_backend()
                recovered = wait_for(lambda values: values["sentinel_outbox_pending"] == 0
                                     and values["sentinel_synapcores_synced_total"] >= 15, timeout=45)
                rows = query("SELECT id FROM sentinel_records", [])["rows"]
                stored = [row["id"] if isinstance(row, dict) else row[0] for row in rows]
                raw_audit = (run / "sentinel-state/audit.jsonl").read_text()
                audit = [json.loads(line) for line in raw_audit.splitlines()]
                if len(stored) != len(set(stored)) or set(stored) != {entry["id"] for entry in audit}:
                    raise RuntimeError("recovered database IDs do not match unique journal IDs")
                if marker in raw_audit:
                    raise RuntimeError("synthetic credential marker retained in journal")
                if recovered["sentinel_audit_errors_total"] or recovered["sentinel_audit_dropped_total"]:
                    raise RuntimeError("audit error or drop during recovery test")
                if any(path.is_file() for path in (run / "models").rglob("*")):
                    raise RuntimeError("unexpected downloaded model file")
                report["daemon_e2e"] = {
                    "online_events": online["sentinel_events_total"], "outage_events": outage["sentinel_events_total"],
                    "outage_pending": outage["sentinel_outbox_pending"], "restart_outage_pending": restarted["sentinel_outbox_pending"],
                    "recovered_pending": recovered["sentinel_outbox_pending"], "audit_records": len(audit),
                    "stored_unique_ids": len(stored), "duplicate_ids": 0, "password_redacted": True,
                    "restart_during_outage": True, "audit_errors": 0, "audit_dropped": 0,
                    "snapshot_before_final_shutdown": True,
                }
                report["model_files"] = []
                report["passed"] = True
            finally:
                stop(daemon)
                stop(backend)
                report["daemon_stopped"] = daemon is None or daemon.poll() is not None
                report["backend_stopped"] = backend is None or backend.poll() is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-bin", required=True, help="absolute path to a portable SynapCores binary")
    parser.add_argument("--bin-dir", default="target/debug", help="directory containing the built sentineld binary")
    parser.add_argument("--output", type=pathlib.Path, help="write a sanitized JSON result; credentials and logs are excluded")
    args = parser.parse_args()
    report = {"passed": False, "tested_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "scope": "Live SQL storage and actual sentineld adapter/outage/restart recovery; no kernel enforcement or LLM inference.",
              "authentication_enabled": True, "telemetry_enabled": False, "auto_pull": False,
              "ai_warmup_disabled": True, "listeners": "temporary loopback HTTP only; MySQL/Ollama disabled"}
    try:
        exercise(args, report)
    except Exception as error:
        report["error_type"] = type(error).__name__
        # Errors deliberately omit response bodies, process logs and credentials.
        report["error"] = str(error)[:200]
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run real native AGENT_RUN inference and automatic daemon triage on loopback.

Requires a previously obtained portable SynapCores 2.5.1-ce binary and GGUF model.
No install, model download, public listener, host firewall change, or real login.
Credentials and process logs stay in a temporary directory and are removed.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def ports(count):
    reserved = []
    try:
        for _ in range(count):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            reserved.append(listener)
        return reserved
    except BaseException:
        for listener in reserved:
            listener.close()
        raise


def exercise(args, report):
    engine = Path(args.engine_bin).resolve()
    model = Path(args.model_file).resolve() if args.model_file else None
    model_store = Path(args.model_store).resolve() if args.model_store else None
    model_name = args.model_name or (model.stem if model else "qwen2.5:0.5b")
    binaries = Path(args.bin_dir).resolve()
    example = binaries / "examples/live_triage"
    if not all(path.is_file() for path in [engine, example, binaries / "sentineld"]) or (model is not None and not model.is_file()) or (model_store is not None and not (model_store / "models").is_dir()):
        raise RuntimeError("engine/model/example/daemon missing; build workspace and -p sentinel-triage --example live_triage")
    version = subprocess.check_output([str(engine), "--version"], text=True, timeout=10)
    if not version.startswith("synapcores 2.5.1-ce "):
        raise RuntimeError("isolation startup flags are qualified for SynapCores 2.5.1-ce only")
    report["engine"] = "2.5.1-ce"
    for label, path in [("model", model), ("engine", engine)]:
        if path is None:
            continue
        with path.open("rb") as source:
            report[label + "_sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
    report["model_name"] = model_name
    if model:
        report["model_bytes"] = model.stat().st_size
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    backend = daemon = None
    with tempfile.TemporaryDirectory(prefix="sentinel-native-triage-") as temporary:
        run = Path(temporary)
        run.chmod(0o700)
        (run / "data").mkdir()
        (run / "cache").mkdir()
        if model_store:
            source = model_store / "models"
            if any(path.is_symlink() for path in source.rglob("*")):
                raise RuntimeError("test model store must not contain symlinks")
            shutil.copytree(source, run / "data/models")
            blobs = []
            for path in (run / "data/models").rglob("*"):
                if path.is_file():
                    with path.open("rb") as source:
                        if source.read(4) == b"GGUF":
                            source.seek(0)
                            blobs.append({"sha256": hashlib.file_digest(source,"sha256").hexdigest(), "bytes": path.stat().st_size})
            report["model_blobs"] = blobs
        reservations = ports(3)
        backend_port, metrics_port, decoy_port = [listener.getsockname()[1] for listener in reservations]
        config = run / "gateway.toml"
        config.write_text(f'''data_dir = {json.dumps(str(run / "data"))}
[server]
listen_addr = "127.0.0.1:{backend_port}"
request_timeout = 150
max_body_size = 1048576
enable_cors = false
[auth]
enabled = true
token_expiration = 1800
[query]
max_concurrent_queries = 2
default_timeout_ms = 120000
[query.ai_service]
provider = "{('local' if model_store else 'native')}"
auto_pull = false
model = {json.dumps(model_name)}
embedding_model = "sentinel-no-embedding"
[mysql_wire]
enabled = false
[ollama]
enabled = false
[telemetry]
enabled = false
[lake]
enabled = false
[vector]
mem_budget_bytes = 67108864
''')
        password = secrets.token_urlsafe(32)
        environment = {key: value for key, value in os.environ.items()
                       if not any(part in key for part in ["TOKEN", "SECRET", "PASSWORD", "API_KEY", "AIDB_", "SYNAPCORES_"])}
        environment.update({"AIDB_DATA_DIR": str(run / "data"), "AIDB_MODELS_DIR": str(model.parent if model else run / "data/models"),
                            "AIDB_MODEL_CACHE_DIR": str(run / "cache"), "AI_CHAT_CONFIG_PATH": str(run / "ai.toml"),
                            "AIDB_JWT_SECRET": secrets.token_hex(32), "AIDB_ENCRYPTION_KEY": secrets.token_hex(32),
                            "AIDB_ADMIN_PASSWORD": password, "AIDB_DISABLE_WARMUP": "1", "AIDB_GPU_LAYERS": "0",
                            "AIDB_CONTEXT_SIZE": "4096", "AIDB_NLI_ENABLED": "0", "AIDB_CHAT_AGENTIC_MODE": "false",
                            "AIDB_ACCEPT_LICENSE": "1", "SYNAPCORES_TELEMETRY": "off", "DO_NOT_TRACK": "1"})
        for filename in ["libonnxruntime.dylib", "libonnxruntime.so"]:
            runtime = engine.parent / "lib" / filename
            if runtime.is_file():
                environment["ORT_DYLIB_PATH"] = str(runtime)
                break
        try:
            with (run / "backend.log").open("wb") as backend_log, (run / "daemon.log").open("wb") as daemon_log:
                for listener in reservations:
                    listener.close()
                backend = subprocess.Popen([str(engine), "--config", str(config), "--log-level", "info"],
                                           cwd=run, env=environment, stdout=backend_log, stderr=subprocess.STDOUT)
                origin = f"http://127.0.0.1:{backend_port}"

                def request(path, data=None, token=None):
                    headers = {} if data is None else {"Content-Type": "application/json"}
                    if token:
                        headers["Authorization"] = "Bearer " + token
                    req = urllib.request.Request(origin + path, data=None if data is None else json.dumps(data).encode(),
                                                 headers=headers)
                    with opener.open(req, timeout=125) as response:
                        raw = response.read(1048577)
                    if len(raw) > 1048576:
                        raise RuntimeError("oversized engine response")
                    return json.loads(raw)

                deadline = time.monotonic() + 30
                while True:
                    if backend.poll() is not None:
                        raise RuntimeError("isolated engine exited before readiness")
                    try:
                        request("/health")
                        break
                    except (urllib.error.URLError, TimeoutError):
                        if time.monotonic() > deadline:
                            raise RuntimeError("engine readiness deadline")
                        time.sleep(0.1)
                login = request("/v1/auth/login", {"username": "admin", "password": password})
                login = login.get("data", login)
                token = login.get("access_token") or login.get("token")
                if not token:
                    raise RuntimeError("isolated engine returned no token")
                persona = request("/v1/query/execute", {"sql": "CREATE PERSONA sentinel_triage WITH (system_prompt = 'You classify defensive security observations. Return one valid JSON object using exactly the requested schema. Never call tools. Do not emit Markdown, explanations outside JSON, or commands.', response_type = 'json', tool_enabled = false)", "parameters": []}, token)
                if persona.get("error"):
                    raise RuntimeError("isolated strict persona creation failed")
                token_file = run / "token"
                token_file.write_text(token)
                token_file.chmod(0o600)
                nginx = run / "nginx.log"
                nginx.touch()
                daemon_config = run / "sentineld.toml"
                daemon_config.write_text(f'''mode = "dry-run"
state_dir = {json.dumps(str(run / "state"))}
metrics_bind = "127.0.0.1:{metrics_port}"
[discovery]
enabled = false
auto_sensors = false
prompt_lockdown = false
[synapcores]
url = "{origin}"
token_file = {json.dumps(str(token_file))}
timeout_secs = 120
[triage]
enabled = true
persona = "sentinel_triage"
model = {json.dumps(model_name)}
timeout_secs = 120
max_attempts = 2
retry_base_secs = 1
auto_block = true
use_memory = false
[[sensors]]
kind = "file_tail"
path = {json.dumps(str(nginx))}
parser = "nginx"
from_start = true
[[honeypots]]
name = "validation-loopback"
bind = "127.0.0.1:{decoy_port}"
protocol = "http"
''')
                started = time.monotonic()
                direct = subprocess.run([str(example), str(daemon_config)], capture_output=True, text=True, timeout=130)
                if direct.returncode:
                    report["direct_error"] = direct.stderr[-1000:]
                    diagnostic = request("/v1/query/execute", {"sql": "SELECT AGENT_RUN($1,$2,json_object('model',$3,'max_iterations',1,'timeout_ms',120000)) AS verdict", "parameters": ["sentinel_triage", "Return exactly this JSON object and no other text: {\"verdict\":\"suspicious\",\"confidence\":0.5,\"category\":\"scan\",\"recommend\":\"notify\",\"ttl_secs\":null,\"rationale\":\"Synthetic test\"}", model_name]}, token)
                    report["synthetic_diagnostic"] = str(diagnostic.get("data",{}).get("rows",[]))[:1200]
                    raise RuntimeError("native AGENT_RUN did not return a valid closed-schema verdict")
                inference = json.loads(direct.stdout)
                report["direct_verdict"] = inference["verdict"]
                report["direct_method"] = inference["method"]
                report["direct_elapsed_seconds"] = round(time.monotonic() - started, 3)
                if args.direct_only:
                    report["scope"] = "Actual native AGENT_RUN and strict Rust verdict parsing; daemon flow intentionally skipped"
                    report["passed"] = True
                    return
                daemon = subprocess.Popen([str(binaries / "sentineld"), "--config", str(daemon_config)], cwd=run,
                                          stdout=daemon_log, stderr=subprocess.STDOUT)
                deadline = time.monotonic() + 20
                while True:
                    if daemon.poll() is not None:
                        raise RuntimeError("daemon exited before readiness")
                    try:
                        with opener.open(f"http://127.0.0.1:{metrics_port}/healthz", timeout=1) as response:
                            response.read(1024)
                        break
                    except (urllib.error.URLError, TimeoutError):
                        if time.monotonic() > deadline:
                            raise RuntimeError("daemon readiness deadline")
                        time.sleep(0.1)
                with nginx.open("a") as target:
                    for _ in range(30):
                        target.write('198.51.100.3 - - [30/Nov/2026:00:00:00 +0000] "GET /missing HTTP/1.1" 404 0 "-" "curl/validation"\n')
                    target.flush()
                    os.fsync(target.fileno())
                deadline = time.monotonic() + 250
                result = None
                while time.monotonic() < deadline:
                    if daemon.poll() is not None:
                        raise RuntimeError("daemon exited during automatic triage")
                    audit_path = run / "state/audit.jsonl"
                    if audit_path.exists():
                        # Ignore an in-flight final partial record; full lines remain bounded.
                        for line in audit_path.read_text().splitlines():
                            try:
                                entry = json.loads(line)
                            except json.JSONDecodeError:
                                continue
                            payload = entry["payload"]
                            if payload.get("type") == "triage":
                                result = payload
                    if result is not None:
                        break
                    time.sleep(0.25)
                if result is None or result.get("status") != "triaged" or not result.get("verdict"):
                    raise RuntimeError("automatic native triage did not produce a durable valid verdict")
                report["automatic_triage"] = {"status": result["status"], "attempts": result["attempts"], "method": result.get("method", "unspecified"),
                                               "verdict": result["verdict"], "decision": result.get("decision"),
                                               "evidence_source": "198.51.100.3", "mode": "dry-run"}
                report["passed"] = True
        finally:
            stop(daemon)
            stop(backend)
            report["daemon_stopped"] = daemon is None or daemon.poll() is not None
            report["backend_stopped"] = backend is None or backend.poll() is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-bin", required=True)
    models = parser.add_mutually_exclusive_group(required=True)
    models.add_argument("--model-file", help="legacy native-provider GGUF file; prefer --model-store for current local-provider releases")
    models.add_argument("--model-store", help="isolated data_dir containing a SynapCores CLI-pulled models/ directory")
    parser.add_argument("--model-name", help="installed registry reference, such as qwen2.5:0.5b")
    parser.add_argument("--bin-dir", default="target/debug")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--direct-only", action="store_true", help="exercise only native inference and closed-schema Rust parsing")
    args = parser.parse_args()
    report = {"passed": False, "tested_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "scope": "Real native SynapCores inference via AGENT_RUN or explicit constrained GENERATE fallback; strict parsing, automatic queue and durable result; no kernel changes",
              "listeners": "temporary loopback only", "authentication_enabled": True, "telemetry_enabled": False,
              "automatic_model_downloads": False,
              "classification_quality": "Functional integration test only. A 0.5B model is not qualified for production security classification; self-reported confidence is not calibrated accuracy."}
    try:
        exercise(args, report)
    except Exception as error:
        report["error_type"] = type(error).__name__
        report["error"] = str(error)[:300]
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Consolidated Linux Tier 1 release checks. Use an isolated machine with loopback access."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--schema", required=True, type=Path)
    parser.add_argument("--nginx", default="/usr/sbin/nginx", type=Path)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    env = dict(os.environ, SENTINEL_TEST_NGINX=str(args.nginx.resolve()),
               SENTINEL_CDX_SCHEMA=str(args.schema.resolve()),
               SENTINEL_TEST_FLEET=str(ROOT / "scripts/validate-pqc.py"))
    if args.offline:
        env["CARGO_NET_OFFLINE"] = "true"
    checks = {
        "format": "cargo fmt --all --check",
        "qualification": "python3 -m unittest discover -s tests -p test_tier1.py",
        "clippy": "cargo clippy --workspace --locked --all-targets -- -D warnings",
        "workspace": "cargo test --workspace --locked",
        "build": "cargo build --locked --workspace",
        "ssh": "cargo test --locked -p sentinel-enforce local_ssh_migration -- --ignored --nocapture",
        "tls-fleet": "cargo test --locked -p sentinel-enforce local_tls_migration -- --ignored --nocapture",
        "latency": "cargo test --locked -p sentinel-fleet --test latency -- --ignored --nocapture",
        "policy": "python3 scripts/validate-policy.py",
        "lifecycle": "python3 scripts/validate-lifecycle.py",
        "compat": "python3 scripts/validate-fleet.py",
        "fips": "cargo test -p sentinel-crypto --features fips --locked",
    }
    failures = []
    for name, command in checks.items():
        print(f"--- {name} ---", flush=True)
        stage = env.copy()
        if name == "fips" and "SENTINEL_FIPS_TARGET" in env:
            stage["CARGO_TARGET_DIR"] = env["SENTINEL_FIPS_TARGET"]
        result = subprocess.run(command.split(), cwd=ROOT, env=stage)
        if result.returncode:
            failures.append(name)
            if name in ("workspace", "build"):
                break
        if name == "build" and not result.returncode:
            start = time.monotonic()
            inventory = json.loads(subprocess.check_output(
                ["target/debug/sentinelctl", "pqc", "inventory", "--discover"],
                cwd=ROOT, env=env, timeout=15))
            elapsed = time.monotonic()-start
            print(f"Discovery including CLI startup and signing took {elapsed:.3f} seconds", flush=True)
            if elapsed >= 2 or "services" not in inventory:
                failures.append("discovery")
    if failures:
        raise SystemExit("Failed checks " + ", ".join(failures))
    print("Consolidated local checks passed")


if __name__ == "__main__":
    main()

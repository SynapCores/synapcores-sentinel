#!/usr/bin/env python3
"""Build and run the local acceptance suite, retaining failures and JSON results.

Default checks use temporary loopback services and synthetic evidence. Native
model inference, public feed downloads and privileged Linux labs require their
explicit flags. No engine or model is downloaded by this runner.

Examples:
  python3 scripts/validate-complete.py --rust-checks
  python3 scripts/validate-complete.py --skip-build --output docs/complete-validation-results.json
  python3 scripts/validate-complete.py --native-triage --engine-bin /path/synapcores \\
      --model-store /path/isolated-data --model-name qwen2.5:0.5b
  python3 scripts/validate-complete.py --live-feeds
  sudo python3 scripts/validate-complete.py --skip-build --linux-kernel
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
MAX_REPORT_BYTES = 8 * 1024 * 1024


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def read_json(path):
    if not path.is_file() or path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError("report missing or exceeds 8 MiB")
    return json.loads(path.read_text())


def stop_group(process):
    """Also stop daemons a timed-out harness started in this process group."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    # A harness can exit while its daemon remains alive. Kill any remaining
    # members of the dedicated group rather than checking only the parent PID.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


class Suite:
    def __init__(self, args):
        self.args = args
        self.started = time.monotonic()
        self.run_dir = args.output_dir / ("run-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8])
        self.run_dir.mkdir(parents=True)
        self.results = {}
        self.report = {
            "passed": False,
            "started_at_utc": utc_now(),
            "scope": "Portable daemon acceptance; optional checks are listed explicitly. Passing this suite does not qualify model accuracy or volumetric DDoS capacity.",
            "platform": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(), "python": platform.python_version()},
            "bin_dir": str(args.bin_dir),
            "artifacts_dir": str(self.run_dir),
            "public_feed_downloads_requested": args.live_feeds,
            "native_inference_requested": args.native_triage,
            "linux_kernel_labs_requested": args.linux_kernel,
            "checks": [],
        }
        self.save()

    def save(self):
        self.report["elapsed_seconds"] = round(time.monotonic() - self.started, 3)
        write_json(self.args.output, self.report)

    def record(self, name, status, **details):
        item = {"name": name, "status": status, **details}
        self.results[name] = item
        self.report["checks"].append(item)
        self.save()
        print(f"[{status}] {name}" + (": " + details["reason"] if "reason" in details else ""), flush=True)
        return item

    def skip(self, name, reason):
        return self.record(name, "skipped", reason=reason)

    def run(self, name, command, dependencies=(), report_kind=None):
        unavailable = [dependency for dependency in dependencies if self.results[dependency]["status"] != "passed"]
        if unavailable:
            return self.skip(name, "prerequisite failed: " + ", ".join(unavailable))
        log = self.run_dir / (name + ".log")
        child_report = self.run_dir / (name + ".json")
        command = [str(part) for part in command]
        if report_kind == "file":
            command += ["--output", str(child_report)]
        print("[running] " + name, flush=True)
        started = time.monotonic()
        error = None
        returncode = None
        interrupted = False
        with log.open("wb") as output:
            try:
                process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    returncode = process.wait(timeout=self.args.timeout_secs)
                except subprocess.TimeoutExpired:
                    error = f"check exceeded {self.args.timeout_secs}-second deadline; process group stopped"
                    stop_group(process)
                    returncode = process.returncode
                except KeyboardInterrupt:
                    error = "interrupted; process group stopped"
                    interrupted = True
                    stop_group(process)
                    returncode = process.returncode
            except OSError as exception:
                error = type(exception).__name__ + ": " + str(exception)
        details = {"command": command, "exit_code": returncode, "elapsed_seconds": round(time.monotonic() - started, 3), "log": str(log)}
        if report_kind:
            try:
                child = read_json(child_report if report_kind == "file" else log)
                if not isinstance(child, dict):
                    raise ValueError("report root must be an object")
                if report_kind == "stdout":
                    # The live example retains its persistent publisher cooldown
                    # cache; a valid cache hit is a valid result, too.
                    feeds = child.get("feeds", [])
                    if len(feeds) != 2 or any(feed.get("error") is not None or feed.get("entries", 0) < 1 or feed.get("expires_at_ms", 0) <= time.time() * 1000 for feed in feeds):
                        raise ValueError("expected two nonempty, unexpired, error-free official feeds")
                    child["passed"] = True
                    child["scope"] = "Explicit official HTTPS refresh or unexpired last-known-good cache, preserving publisher cooldowns; no kernel update"
                    write_json(child_report, child)
                if child.get("passed") is not True:
                    error = error or "child report did not declare passed=true"
                details["report"] = str(child_report)
                details["result"] = child
            except (OSError, ValueError, TypeError) as exception:
                error = error or "invalid child report: " + str(exception)
        if returncode != 0:
            error = error or f"process exited with status {returncode}"
        if error:
            details["reason"] = error
        item = self.record(name, "failed" if error else "passed", **details)
        if interrupted:
            raise KeyboardInterrupt
        return item

    def binaries(self):
        names = ["sentineld", "sentinelctl", "sentinel-enforcer"]
        missing = [name for name in names if not (self.args.bin_dir / name).is_file() or not os.access(self.args.bin_dir / name, os.X_OK)]
        if missing:
            return self.record("binaries", "failed", reason="missing executable(s): " + ", ".join(missing))
        hashes = {}
        for name in names:
            with (self.args.bin_dir / name).open("rb") as source:
                digest = hashlib.sha256()
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(block)
                hashes[name] = digest.hexdigest()
        return self.record("binaries", "passed", sha256=hashes)

    def finish(self, interrupted=False):
        # An interruption or runner exception must not make unexecuted checks
        # disappear from the report.
        expected = ["build", "rustfmt", "clippy", "rust_tests", "ai_evaluator_tests", "release_package_tests", "binaries", "local", "overload", "onboarding", "fleet", "triage_policy", "flood", "native_triage", "live_feeds", "linux_netns", "linux_signed_feeds"]
        for name in expected:
            if name not in self.results:
                self.skip(name, "not reached after runner interruption or failure")
        self.report["interrupted"] = interrupted
        self.report["finished_at_utc"] = utc_now()
        self.report["counts"] = {status: sum(item["status"] == status for item in self.report["checks"]) for status in ["passed", "failed", "skipped"]}
        self.report["passed"] = not interrupted and self.report["counts"]["failed"] == 0
        self.save()
        print(f"Consolidated report: {self.args.output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin-dir", type=Path, default=ROOT / "target/debug")
    parser.add_argument("--skip-build", action="store_true", help="reuse existing binaries, including selected optional examples")
    parser.add_argument("--rust-checks", action="store_true", help="also run rustfmt, strict Clippy and workspace tests")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "validation-results", help="retained per-run logs and individual JSON reports")
    parser.add_argument("--output", type=Path, help="consolidated JSON; defaults to OUTPUT_DIR/summary.json")
    parser.add_argument("--timeout-secs", type=int, default=600, help="per-check deadline, 30..3600 seconds")
    parser.add_argument("--attempts", type=int, default=10000, help="normal synthetic login workload, 1000..100000")
    parser.add_argument("--native-triage", action="store_true", help="explicitly run a previously installed local engine/model")
    parser.add_argument("--engine-bin", type=Path)
    models = parser.add_mutually_exclusive_group()
    models.add_argument("--model-store", type=Path)
    models.add_argument("--model-file", type=Path)
    parser.add_argument("--model-name")
    parser.add_argument("--live-feeds", action="store_true", help="explicitly allow official Spamhaus/blocklist.de HTTPS fetches")
    parser.add_argument("--feed-cache", type=Path, default=ROOT / "target/validation-feed-cache", help="persistent feed cache/cooldowns; do not remove between runs")
    parser.add_argument("--linux-kernel", action="store_true", help="explicitly run isolated nftables labs; root in disposable Linux VM only")
    args = parser.parse_args()
    if sys.flags.optimize:
        parser.error("run Python without -O/PYTHONOPTIMIZE; the acceptance harnesses require assertions")
    if not 30 <= args.timeout_secs <= 3600 or not 1000 <= args.attempts <= 100000:
        parser.error("timeout must be 30..3600 seconds and attempts must be 1000..100000")
    if args.native_triage and (not args.engine_bin or not (args.model_store or args.model_file)):
        parser.error("--native-triage requires --engine-bin and --model-store or --model-file")
    if not args.native_triage and any([args.engine_bin, args.model_store, args.model_file, args.model_name]):
        parser.error("engine/model options require --native-triage")
    args.bin_dir = args.bin_dir.resolve()
    args.output_dir = args.output_dir.resolve()
    args.output = (args.output or args.output_dir / "summary.json").resolve()
    args.feed_cache = args.feed_cache.resolve()
    if not args.skip_build and args.bin_dir != ROOT / "target/debug":
        parser.error("custom --bin-dir requires --skip-build; build those binaries separately")
    suite = Suite(args)
    interrupted = False
    try:
        if args.skip_build:
            suite.skip("build", "--skip-build selected; existing executable hashes are recorded")
        else:
            suite.run("build", ["cargo", "build", "--workspace", "--locked"])
        if args.rust_checks:
            suite.run("rustfmt", ["cargo", "fmt", "--all", "--", "--check"])
            suite.run("clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"])
            suite.run("rust_tests", ["cargo", "test", "--workspace", "--locked"])
        else:
            for name in ["rustfmt", "clippy", "rust_tests"]:
                suite.skip(name, "not selected; add --rust-checks")
        suite.run("tier1_qualification", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_tier1.py", "-v"])
        suite.run("ai_evaluator_tests", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_ai_evaluation.py", "-v"])
        suite.run("release_package_tests", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_package_release.py", "-v"])
        suite.binaries()
        prerequisites = ["binaries"] + ([] if args.skip_build else ["build"])
        python = sys.executable
        for name, script, options in [
            ("local", "validate.py", ["--attempts", args.attempts]),
            ("overload", "validate.py", ["--attempts", 10000, "--queue-capacity", 64]),
            ("onboarding", "validate-onboarding.py", []),
            ("fleet", "validate-fleet.py", []),
            ("triage_policy", "validate-triage-policy.py", []),
            ("flood", "validate-flood.py", ["--connections", 1000]),
        ]:
            suite.run(name, [python, ROOT / "scripts" / script, "--bin-dir", args.bin_dir, *options], prerequisites, "file")
        if args.native_triage:
            native_dependencies = prerequisites.copy()
            if not args.skip_build:
                suite.run("build_native_example", ["cargo", "build", "--locked", "-p", "sentinel-triage", "--example", "live_triage"])
                native_dependencies.append("build_native_example")
            options = ["--engine-bin", args.engine_bin.resolve(), "--model-store" if args.model_store else "--model-file", (args.model_store or args.model_file).resolve()]
            if args.model_name:
                options += ["--model-name", args.model_name]
            suite.run("native_triage", [python, ROOT / "scripts/validate-triage.py", "--bin-dir", args.bin_dir, *options], native_dependencies, "file")
        else:
            suite.skip("native_triage", "not selected; requires explicit --native-triage and installed engine/model paths; no model download")
        if args.live_feeds:
            feed_dependencies = prerequisites.copy()
            if not args.skip_build:
                suite.run("build_feed_example", ["cargo", "build", "--locked", "-p", "sentinel-intel", "--example", "live_feeds"])
                feed_dependencies.append("build_feed_example")
            suite.run("live_feeds", [args.bin_dir / "examples/live_feeds", args.feed_cache], feed_dependencies, "stdout")
        else:
            suite.skip("live_feeds", "not selected; requires explicit --live-feeds to permit public publisher requests")
        if args.linux_kernel:
            if sys.platform != "linux" or os.geteuid() != 0:
                suite.record("linux_prerequisites", "failed", reason="--linux-kernel requires root in a disposable Linux VM; no automatic sudo")
                linux_dependencies = prerequisites + ["linux_prerequisites"]
            else:
                linux_dependencies = prerequisites
            suite.run("linux_netns", ["bash", ROOT / "scripts/linux-netns-validation.sh", "--skip-build", "--bin-dir", args.bin_dir], linux_dependencies)
            suite.run("linux_signed_feeds", [python, ROOT / "scripts/validate-linux-feeds.py", "--bin-dir", args.bin_dir], linux_dependencies, "file")
        else:
            suite.skip("linux_netns", "not selected; --linux-kernel requires disposable Linux root/network-namespace capabilities")
            suite.skip("linux_signed_feeds", "not selected; signed-fixture kernel test requires --linux-kernel; no public feed requests")
    except KeyboardInterrupt:
        interrupted = True
    except Exception as exception:
        suite.record("runner", "failed", reason=type(exception).__name__ + ": " + str(exception))
    finally:
        suite.finish(interrupted)
    return 130 if interrupted else (0 if suite.report["passed"] else 1)


if __name__ == "__main__":
    raise SystemExit(main())

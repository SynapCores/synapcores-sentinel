#!/usr/bin/python3 -I
"""Collect sealed-boot receipts or check signed receipts against a live strict fleet."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import tempfile
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sentinel_lifecycle as life


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def capture(output, ctl):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    check(os.geteuid() == 0 and len(Path("/proc/swaps").read_text().splitlines()) == 1,
          "root and disabled swap required")
    check(Path("/sys/class/tpm/tpm0/tpm_version_major").read_text().strip() == "2",
          "TPM 2.0 required")
    for unit in ("sentinel-credentials.service", "sentineld.service"):
        life.command("/usr/bin/systemctl", "is-active", "--quiet", unit)
    node = life.Node(life.ROOT, life.RUN)
    check(life.private(node.backend) == b"host+tpm2", "requires TPM-backed enrollment")
    files = node.load()
    name = node.identity()
    check(name not in ("ca", "admin"), "daemon identity required")
    node.validate(name, files["tls.cert.pem"], files["tls.key.pem"])
    for filename in ("tls.cert.pem", "tls.key.pem", "evidence.der"):
        check(life.private(node.run / filename) == files[filename], "runtime credential mismatch")
        check((Path("/run/sentinel-fleet") / filename).read_bytes() == files[filename],
              "daemon credential mismatch")
    receipt = dict(host=name, machine=hashlib.sha256(Path("/etc/machine-id").read_bytes()).hexdigest(),
                   boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                   certificate=life.fingerprint(files["tls.cert.pem"]), backend="host+tpm2",
                   observed_ms=time.time_ns() // 1000000)
    with output.open("x") as dest:
        json.dump(receipt, dest, sort_keys=True)
    life.command(ctl, "pqc", "attest", "sign", output, "--key", node.run / "evidence.der")


def validate(pairs, report, now):
    check(len(pairs) >= 3 and "hub" in pairs, "need hub and at least two agents")
    check(len({b["machine"] for _, b in pairs.values()}) == len(pairs), "duplicate machine")
    check(len({b["certificate"] for _, b in pairs.values()}) == len(pairs), "duplicate leaf")
    check(0 <= now - report["generated_ms"] <= 300000, "stale fleet report")
    peers = report["components"]["fleet_tls"]["peers"]
    for name, (a, b) in pairs.items():
        check(name not in ("admin", "ca") and a["host"] == b["host"] == name, "wrong identity")
        check(a["backend"] == b["backend"] == "host+tpm2", "TPM evidence missing")
        check(a["machine"] == b["machine"] and a["boot"] != b["boot"], "no reboot observed")
        check(now - 86400000 <= a["observed_ms"] < b["observed_ms"] <= now, "invalid receipt time")
        if name == "hub":
            continue
        peer = peers[name]
        check(peer["certificate_sha256"] == b["certificate"] and
              peer["hub_certificate_sha256"] == pairs["hub"][1]["certificate"], "wrong live pin")
        check(max(b["observed_ms"], pairs["hub"][1]["observed_ms"], now - 300000)
              <= peer["observed_ms"] <= now, "need a fresh post-boot handshake")
        check(peer["protocol"] == "TLSv1_3" and peer["hybrid"] is True and
              peer["enforced"] is True and peer["policy"]["compat_mode"] is False
              and peer["policy_restricted"] is False, "strict transport required")


def verify(directory, pins, config, ctl):
    pairs = {}
    keys = set()
    for key in pins.glob("*.pub"):
        name = life.checked_id(key.stem)
        public = bytes.fromhex(key.read_text().strip())
        check(public not in keys, "shared evidence key")
        keys.add(public)
        pair = []
        for phase in ("before", "after"):
            path = directory / f"{name}.{phase}.json"
            with tempfile.TemporaryDirectory() as work:
                copy = Path(work) / "receipt"
                copy.write_bytes(path.read_bytes())
                Path(str(copy) + ".sig").write_bytes(Path(str(path) + ".sig").read_bytes())
                life.command(ctl, "pqc", "attest", "verify", copy, "--public-key", key)
                pair.append(json.loads(copy.read_bytes()))
        pairs[name] = pair
    live = life.command(ctl, "pqc", "fleet", "--config", config, "--public-key", pins / "hub.pub")
    validate(pairs, json.loads(live), time.time_ns() // 1000000)
    print("Verified signed boot receipts and live strict handshakes for", sorted(pairs))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ctl", type=Path, default=Path("/usr/local/bin/sentinelctl"))
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("capture").add_argument("output", type=Path)
    review = sub.add_parser("verify")
    for name in ("directory", "pins", "config"):
        review.add_argument(name, type=Path)
    args = parser.parse_args()
    if args.action == "capture":
        capture(args.output, args.ctl)
    else:
        verify(args.directory, args.pins, args.config, args.ctl)


if __name__ == "__main__":
    main()

"""Local Linux acceptance for a strict three-node fleet. Requires OpenSSL 3.5+."""
import argparse
import contextlib
import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", default=Path(__file__).resolve().parents[1] / "target/debug", type=Path)
    parser.add_argument("--schema", type=Path, help="Local CycloneDX 1.6 JSON schema")
    parser.add_argument("--listener", type=int)
    parser.add_argument("--ca", type=Path)
    args = parser.parse_args()
    ctl = args.bin_dir.resolve() / "sentinelctl"
    daemon = args.bin_dir.resolve() / "sentineld"

    def run(*cmd):
        return subprocess.check_output(cmd, timeout=20)

    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp) / "fleet"
        run(ctl, "fleet", "provision", root, "--hosts", "alpha,beta")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            addr = "127.0.0.1:" + str(sock.getsockname()[1])

        def stop(process):
            process.terminate()
            process.wait(timeout=10)

        admin = root / "admin.toml"
        admin.write_text(admin.read_text().replace("127.0.0.1:9791", addr))
        processes = []
        for host in ["hub", "alpha", "beta"]:
            config = root / (host + ".toml")
            text = config.read_text().replace("127.0.0.1:9791", addr)
            text = text.replace("127.0.0.1:9789", "127.0.0.1:0")
            text = text.replace("export_interval_secs = 60", "export_interval_secs = 5")
            if host=="alpha" and args.listener:
                text=text.replace("[fleet]","[fleet]\nshare_pqc = true",1)
                start=text.index("[discovery]")
                text=text[:start]+text[start:].replace("enabled = false","enabled = true",1)
                text=text.replace("pqc_listeners = []","")
                text+=f'\n[[discovery.pqc_listeners]]\nservice="nginx"\nprotocol="tls"\naddress="127.0.0.1:{args.listener}"\nserver_name="localhost"\nca="{args.ca}"\n'
            config.write_text(text)
            proc = subprocess.Popen([daemon, "--config", config], stdout=subprocess.DEVNULL)
            stack.callback(stop, proc)
            processes.append(proc)
        report = root / "state-hub/reports/activity.json"
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            assert all(p.poll() is None for p in processes), "daemon exited"
            if report.exists():
                tls = json.loads(report.read_text())["components"].get("fleet_tls") or {}
                peers = tls.get("peers", {})
                if all(h in peers for h in ("alpha", "beta")):
                    break
            time.sleep(0.2)
        else:
            raise AssertionError("missing peer evidence")
        for peer in peers.values():
            assert peer["group"] == "X25519MLKEM768" and peer["enforced"]
            assert peer["protocol"] == "TLSv1_3" and not peer["policy"]["compat_mode"]
        key = root / "hub.evidence.der"
        public = root / "hub.evidence.pub"
        run(ctl, "pqc", "attest", "verify", report, "--public-key", public)
        head = root / "state-hub/fleet-hub/tls.jsonl"
        if args.listener:
            # Allow the agent discovery task and authenticated audit replication to converge.
            until=time.monotonic()+45
            while True:
                live=json.loads(run(ctl,"pqc","fleet","--config",admin,"--public-key",public))
                hosts=live["components"]["fleet_posture"]["hosts"]
                row=next(h for h in hosts if h["host"]=="alpha")
                if row["agent_report"] and row["agent_report"]["listeners"]:
                    assert row["agent_report"]["listeners"][0]["hybrid"], row
                    break
                assert time.monotonic()<until, hosts
                time.sleep(1)
            report=root/"verified-fleet.json"
            run(ctl,"pqc","fleet","--config",admin,"--public-key",public,"--output",report)
            run(ctl,"pqc","attest","verify",report,"--public-key",public)
        bom = root / "fleet.cdx.json"
        run(ctl, "pqc", "cbom", "--report", report, "--report-public-key", public, "--output", bom, "--signing-key", key)
        run(ctl, "pqc", "attest", "verify", bom, "--public-key", public)
        assert len(json.loads(bom.read_text())["components"]) >= 2
        if args.schema:
            import jsonschema
            validator = jsonschema.Draft7Validator(json.loads(args.schema.read_text()),
                                                    format_checker=jsonschema.FormatChecker())
            validator.validate(json.loads(bom.read_text()))
        # Verify the exact CBOM bytes independently with the fixture's OpenSSL public key.
        pub = root / "verify.pem"
        sig = root / "signature.bin"
        run("openssl", "pkey", "-inform", "DER", "-in", key, "-pubout", "-out", pub)
        sig.write_bytes(bytes.fromhex(json.loads(Path(str(bom)+".sig").read_text())["signature"]))
        run("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub,
            "-rawin", "-in", bom, "-sigfile", sig)
        if args.listener:
            assert any("listener-" in c["bom-ref"] for c in json.loads(bom.read_text())["components"])
        for proc in reversed(processes):
            stop(proc)
        stack.pop_all()
        anchor=json.loads(run(ctl,"pqc","attest","journal",head,"--public-key",public))["head"]
        run(ctl,"pqc","attest","journal",head,"--public-key",public,"--previous",anchor)
        print("Strict fleet, both peer observations, signed report and CBOM verified.")


if __name__ == "__main__":
    main()

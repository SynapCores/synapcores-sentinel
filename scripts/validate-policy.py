"""Exercise signed policy delivery and enforcement using disposable mTLS daemons."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time


def main():
    ctl, daemon = Path("target/debug/sentinelctl"), Path("target/debug/sentineld")

    def run(*args):
        return subprocess.check_output([ctl, *args], timeout=15)

    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp, ExitStack() as stack:
        site = Path(tmp) / "fleet"
        run("fleet", "provision", site, "--hosts", "alpha,beta")
        key, public = site / "policy.der", site / "policy.pub"
        public.write_bytes(run("pqc", "attest", "generate", key))
        src = site / "policy.json"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            addr = "127.0.0.1:" + str(sock.getsockname()[1])

        for name in ("hub", "admin", "alpha", "beta"):
            profile = site / (name+".toml")
            text = profile.read_text().replace("127.0.0.1:9791", addr).replace("127.0.0.1:9789", "127.0.0.1:0")
            if name != "admin":
                text += f'\n[fleet.policy_sync]\ndomain = "lab"\nmin_revision = 1\npublic_key = "{public}"\n'
            if name == "hub":
                text += f'source = "{src}"\n'
            profile.write_text(text)

        def publish(revision, mode="enforce", domain="lab", weak=False):
            rule = dict(preferred_group="secp256r1MLKEM768", hybrid_required=not weak, compat_mode=weak)
            doc = dict(schema="sentinel-fleet-policy-v1", domain=domain, revision=revision,
                       mode=mode, hub=dict(rule, allow_alternate_hybrid=True), agent=rule)
            stage = site / "stage.json"
            stage.write_text(json.dumps(doc))
            run("pqc", "attest", "sign", stage, "--key", key)
            stage.with_suffix(".json.sig").replace(src.with_suffix(".json.sig"))
            stage.replace(src)

        procs = {}
        def stop(p):
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=10)

        def launch(name):
            p = subprocess.Popen([daemon, "--config", site/(name+".toml")], stdout=subprocess.DEVNULL)
            stack.callback(stop, p)
            procs[name] = p

        def report():
            return json.loads(run("pqc", "fleet", "--config", site/"admin.toml"))["components"]["fleet_tls"]

        def old_group(route):
            request = f"GET /v1/fleet/{route} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            result = subprocess.run(["openssl", "s_client", "-quiet", "-tls1_3",
                                     "-groups", "X25519MLKEM768", "-connect", addr,
                                     "-verify_hostname", "localhost", "-verify_return_error",
                                     "-CAfile", site/"ca.pem", "-cert", site/"alpha.cert.pem",
                                     "-key", site/"alpha.key.pem"], capture_output=True,
                                    input=request.encode(), timeout=10)
            return result.stdout.split(b"\r\n", 1)[0]

        def wait(revision, group):
            deadline = time.monotonic()+45
            while time.monotonic() < deadline:
                assert all(p.poll() is None for p in procs.values())
                try:
                    rows = report()["peers"]
                    if all(rows[h].get("agent_revision") == revision and
                           rows[h]["policy_revision"] == revision and
                           rows[h]["target_kex_match"] == (revision == 2) and
                           rows[h]["group"].lower() == group.lower() for h in ("alpha", "beta")):
                        return
                except (KeyError, subprocess.CalledProcessError):
                    pass
                time.sleep(1)
            raise AssertionError(report())

        publish(1, "audit")
        for name in ("hub", "alpha", "beta"):
            launch(name)
        wait(1, "X25519MLKEM768")
        assert b" 200 " in old_group("recommendations")
        snapshot = json.loads(run("pqc", "inventory", "--discover"))
        assert any(row["service"] == "sentineld" and row["pid"] == procs["hub"].pid
                   and addr in row["listeners"] for row in snapshot["services"]["processes"])
        export = json.loads(run("pqc", "cbom", "--discover"))
        assert any(c["bom-ref"] == f'process-{procs["hub"].pid}' for c in export["components"])
        publish(2)
        wait(2, "secp256r1MLKEM768")
        assert b" 403 " in old_group("recommendations")
        assert b" 200 " in old_group("policy")
        for args in (dict(revision=3, domain="other"), dict(revision=3, weak=True), dict(revision=3, mode="audit"),
                     dict(revision=2, mode="audit"), dict(revision=1)):
            publish(**args)
            time.sleep(3)
            assert report()["policy_revision"] == 2
        src.write_text(src.read_text().replace('"revision": 1', '"revision": 4'))
        time.sleep(3)
        assert report()["policy_revision"] == 2
        for name in ("hub", "alpha", "beta"):
            stop(procs[name])
            launch(name)
        wait(2, "secp256r1MLKEM768")
        print("Audit, enforced group change, both acknowledgements, rejection and restart passed.")


if __name__ == "__main__":
    main()

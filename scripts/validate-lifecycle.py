"""Exercise real renewal, hot reload, rejection and replay on disposable loopback nodes."""
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from unittest.mock import patch

import sentinel_lifecycle as life


def main():
    os.umask(0o077)
    ctl, daemon = Path("target/debug/sentinelctl"), Path("target/debug/sentineld")
    vault = {}

    def test_store(op, name, data, selected=None):
        if op == "encrypt":
            assert selected in ("host", "host+tpm2")
            token = os.urandom(32)
            vault[(name, token)] = data
            return token
        return vault[(name, data)]

    with tempfile.TemporaryDirectory(dir="/dev/shm") as tmp, contextlib.ExitStack() as stack:
        if os.environ.get("SENTINEL_TEST_SYSTEMD_CREDS") != "1":
            stack.enter_context(patch.object(life, "credential", test_store))
            print("Using isolated in-memory test store. Hardware sealing is untested.")
        owner = life.pwd.getpwuid(os.geteuid())
        stack.enter_context(patch.object(life.pwd, "getpwnam", return_value=owner))
        root = Path(tmp)
        source = root / "pki"
        life.command(ctl, "fleet", "provision", source, "--hosts", "alpha,beta")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            addr = "127.0.0.1:" + str(sock.getsockname()[1])
        nodes, profiles = {}, {}
        for name in ("ca", "hub", "admin", "alpha", "beta"):
            n = life.Node(root / name, root / (name+"-run"), root / (name+"-live"))
            n.bootstrap(name, source)
            nodes[name] = n
            if name == "ca":
                continue
            profile = source / (name+".toml")
            text = profile.read_text().replace("127.0.0.1:9791", addr).replace("127.0.0.1:9789", "127.0.0.1:0")
            text = text.replace("reload_identity = false", "reload_identity = true")
            for before, after in [(name+".key.pem", n.key), (name+".cert.pem", n.cert),
                                  (name+".evidence.der", n.run/"evidence.der"),
                                  ("ca.pem", n.ca), ("recommendations.key", n.run/"recommendations.key")]:
                if name != "admin" and (before != "recommendations.key" or name == "hub"):
                    after = n.live / after.name
                    assert after.stat().st_mode & 0o777 == 0o400
                text = text.replace(str(source/before), str(after))
            if name == "hub":
                text = text.replace("[fleet]", '[fleet]\nrotation_pins_file = "' + str(n.live / "pins.json") + '"')
            profile.write_text(text)
            profiles[name] = profile

        agent = nodes["alpha"]
        saved = agent.bundle.read_bytes()
        with patch.object(life, "credential", side_effect=RuntimeError("keystore unavailable")):
            try:
                agent.save("alpha", {})
            except RuntimeError:
                pass
            else:
                raise AssertionError("failed sealing was accepted")
        assert agent.bundle.read_bytes() == saved
        with patch.object(life, "provider", return_value="host"):
            previous = agent.backend.read_bytes()
            life.atomic(agent.backend, b"host+tpm2")
            try:
                agent.save("alpha", {})
            except ValueError:
                pass
            else:
                raise AssertionError("TPM downgrade was accepted")
            try:
                agent.restore()
            except ValueError:
                pass
            else:
                raise AssertionError("restored TPM bundle without TPM")
            life.atomic(agent.backend, previous)
        assert agent.bundle.read_bytes() == saved

        def send(node, **msg):
            return nodes[node].receive(dict(node=node, **msg))

        def launch(name):
            p = subprocess.Popen([daemon, "--config", profiles[name]], stdout=subprocess.DEVNULL)
            def stop():
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=10)
            stack.callback(stop)
            return p

        def report():
            return json.loads(life.command(ctl, "pqc", "fleet", "--config", profiles["admin"]))["components"]["fleet_tls"]

        def digest(name):
            return life.fingerprint(nodes[name].cert.read_bytes())

        processes = {name: launch(name) for name in ("hub", "alpha", "beta")}

        def wait():
            expected = {name: digest(name) for name in profiles}
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                assert all(proc.poll() is None for proc in processes.values())
                try:
                    rows = report()["peers"]
                    if all(rows[h]["certificate_sha256"] == expected[h] and
                           rows[h]["hub_certificate_sha256"] == expected["hub"] and
                           rows[h]["enforced"] for h in ("alpha", "beta", "admin")):
                        return
                except (subprocess.CalledProcessError, KeyError):
                    pass
                time.sleep(0.5)
            raise AssertionError("live fingerprints did not converge")

        wait()
        assert send("alpha", action="request") == {}
        before = {name: digest(name) for name in profiles}
        with patch.object(life, "RENEW_BEFORE", 90000):
            for name in profiles:
                life.renew(nodes["ca"], name, ["fleet.test"], send)
                assert digest(name) != before[name]
        wait()
        hub = nodes["hub"]
        good = hub.cert.read_bytes()
        life.atomic(hub.live / hub.cert.name, b"invalid")
        time.sleep(3)
        assert report()["hub_certificate_sha256"] == life.fingerprint(good)
        life.atomic(hub.live / hub.cert.name, good)
        good_pins = hub.pins.read_bytes()
        bad = json.loads(good_pins)
        bad["admin"] = bad["alpha"]
        life.atomic(hub.live / hub.pins.name, json.dumps(bad).encode())
        try:
            report()
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("ambiguous pin map accepted")
        life.atomic(hub.live / hub.pins.name, good_pins)
        before_restore = {path.name: path.read_bytes() for path in hub.run.iterdir()}
        for broken in ({"evidence.der": b"incomplete"},
                       dict(hub.load(), **{"tls.key.pem": agent.key.read_bytes()})):
            with patch.object(hub, "load", return_value=broken):
                try:
                    hub.restore()
                except (ValueError, subprocess.CalledProcessError):
                    pass
                else:
                    raise AssertionError("invalid credentials published")
            assert all((hub.run / k).read_bytes() == v for k, v in before_restore.items())
        processes["hub"].terminate()
        processes["hub"].wait(timeout=10)
        for item in [*hub.run.iterdir(), *hub.live.iterdir()]:
            item.unlink()
        hub.restore()
        assert hub.cert.read_bytes() == good
        for filename, expected in before_restore.items():
            assert (hub.run / filename).read_bytes() == expected
            assert (hub.live / filename).read_bytes() == expected
        processes["hub"] = launch("hub")
        wait()
        print("Live hub, admin and two agents renewed. Invalid updates and restart checked.")


if __name__ == "__main__":
    main()

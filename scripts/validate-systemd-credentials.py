#!/usr/bin/python3 -I
"""Isolated Linux systemd credential round trip, including a fresh service process."""
import hashlib
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sentinel_lifecycle as life


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    life.require(os.geteuid() == 0, "requires a disposable systemd host")
    if len(sys.argv) == 3:
        root = Path(sys.argv[1])
        node = life.Node(root / "store", root / "rebooted")
        restored = node.load()["test"]
        life.require(hashlib.sha256(restored).hexdigest() == sys.argv[2], "wrong restored secret")
        life.atomic(node.name, b"other")
        try:
            node.load()
        except subprocess.CalledProcessError:
            return
        raise ValueError("credential accepted for the wrong name")
    life.require(len(sys.argv) == 1, "unexpected arguments")
    with tempfile.TemporaryDirectory(dir="/run") as work:
        root = Path(work)
        node = life.Node(root / "store", root / "initial")
        secret = os.urandom(64)
        life.atomic(node.name, b"test")
        node.save("test", {"test": secret})
        mode = life.private(node.backend).decode()
        subprocess.run(["/usr/bin/systemd-run", "--wait", "--collect", "--pipe",
                        "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes",
                        "--property=ProtectSystem=strict", "--property=ReadWritePaths=" + work,
                        "/usr/bin/python3", "-I", str(Path(__file__).resolve()), work,
                        hashlib.sha256(secret).hexdigest()], check=True, timeout=90)
        print("Sealed credential verified across processes using", mode)


if __name__ == "__main__":
    main()

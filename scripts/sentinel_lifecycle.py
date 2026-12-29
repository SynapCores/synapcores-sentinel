#!/usr/bin/python3 -I
"""Local sealed credentials and operator-driven, pinned fleet renewal (Linux)."""
import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import tempfile
import pwd

OPENSSL = "/usr/bin/openssl"
CREDS = "/usr/bin/systemd-creds"
ROOT = Path("/var/lib/sentinel-credentials")
RUN = Path("/run/sentinel-credentials")
SSH = "/etc/sentinel/renewal.ssh"
RENEW_BEFORE = 8 * 3600


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(*args, data=b"", timeout=20):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, check=True,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=timeout).stdout


def volatile(directory):
    fs = command("/usr/bin/stat", "-f", "-c", "%T", directory).strip()
    require(fs in (b"tmpfs", b"ramfs"), "credentials need volatile storage")


def private(path, directory=False):
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077,
            "expected private owner-only path")
    if not directory:
        require(info.st_size <= 2**20, "oversized input")
        return path.read_bytes()


def atomic(path, data, owner=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        try:
            out.write(data)
            out.flush()
            if owner:
                os.fchown(out.fileno(), owner.pw_uid, owner.pw_gid)
                os.fchmod(out.fileno(), 0o400)
            os.fsync(out.fileno())
            os.replace(out.name, path)
            fd = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(out.name).unlink(missing_ok=True)


def checked_id(name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name), "invalid identity")
    return name


def fingerprint(pem):
    der = command(OPENSSL, "x509", "-outform", "DER", data=pem)
    return hashlib.sha256(der).hexdigest()


def provider():
    hardware = any(Path("/dev").glob("tpm*")) or any(Path("/sys/class/tpm").glob("tpm*"))
    return "host+tpm2" if hardware else "host"


def credential(op, name, data, selected=None):
    args = [CREDS, op, "--name=sentinel-" + name]
    if op == "encrypt":
        require(selected in ("host", "host+tpm2"), "unsafe credential provider")
        args.append("--with-key=" + selected)
    return command(*args, "-", "-", data=data)


class Node:
    def __init__(self, store, run, live=None):
        self.live = live
        self.store, self.run = store, run
        for directory in (store, run):
            directory.mkdir(mode=0o700, exist_ok=True)
            private(directory, True)
        volatile(run)
        self.ca = store / "ca.pem"
        self.pins = store / "pins.json"
        self.bundle = store / "keys.cred"
        self.backend = store / "sealing-mode"
        self.name = store / "identity"
        self.cert = run / "tls.cert.pem"
        self.key = run / "tls.key.pem"
        self.pending = run / "pending.pem"

    def publish(self):
        if self.live is None or self.identity() in ("admin", "ca"):
            return
        owner = pwd.getpwnam("sentineld")
        self.live.mkdir(mode=0o700, exist_ok=True)
        info = self.live.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid(), "untrusted live directory")
        volatile(self.live)
        os.chown(self.live, os.geteuid(), owner.pw_gid)
        os.chmod(self.live, 0o710)
        paths = [self.ca, self.run / "evidence.der"]
        if self.identity() == "hub":
            paths.extend([self.run / "recommendations.key", self.pins])
        for path in paths + [self.key, self.cert]:
            atomic(self.live / path.name, private(path), owner)

    def identity(self):
        return checked_id(private(self.name).decode())

    def save(self, name, files):
        selected = provider()
        if self.backend.exists():
            require(private(self.backend) != b"host+tpm2" or selected == "host+tpm2",
                    "TPM unavailable, refusing credential downgrade")
        plain = json.dumps({k: base64.b64encode(v).decode() for k, v in files.items()}).encode()
        blob = credential("encrypt", name, plain, selected)
        require(credential("decrypt", name, blob) == plain, "seal verification failed")
        atomic(self.backend, selected.encode())
        atomic(self.bundle, blob)

    def load(self):
        mode = private(self.backend)
        require(mode in (b"host", b"host+tpm2"), "invalid sealing mode")
        require(mode != b"host+tpm2" or provider() == "host+tpm2",
                "TPM unavailable, refusing credential restore")
        data = credential("decrypt", self.identity(), private(self.bundle))
        return {k: base64.b64decode(v, validate=True) for k, v in json.loads(data).items()}

    def bootstrap(self, name, source):
        checked_id(name)
        require(not self.bundle.exists(), "already enrolled")
        volatile(source)
        private(source, True)
        atomic(self.ca, private(source / "ca.pem"))
        if name == "ca":
            files = {"ca.key.pem": private(source / "ca.key.pem")}
        else:
            files = {"tls.key.pem": private(source / (name + ".key.pem")),
                     "tls.cert.pem": private(source / (name + ".cert.pem")),
                     "evidence.der": private(source / (name + ".evidence.der"))}
            self.validate(name, files["tls.cert.pem"], files["tls.key.pem"])
            if name in ("hub", "admin"):
                files["recommendations.key"] = private(source / "recommendations.key")
            if name == "hub":
                profile = json.loads(private(source / "hub.fleet.json"))
                pins = {p["host_id"]: [p["cert_sha256"]] for p in profile["peers"]}
                atomic(self.pins, json.dumps(pins).encode())
        atomic(self.name, name.encode())
        self.save(name, files)
        if name != "ca":
            self.restore()

    def restore(self):
        require(self.identity() != "ca", "issuer key is only opened during signing")
        files = self.load()
        name = self.identity()
        required = {"evidence.der", "tls.key.pem", "tls.cert.pem"}
        if name in ("admin", "hub"):
            required.add("recommendations.key")
        require(set(files) == required and all(files.values()), "incomplete credential bundle")
        self.validate(name, files["tls.cert.pem"], files["tls.key.pem"])
        for filename in sorted(required):
            atomic(self.run / filename, files[filename])
        self.publish()

    def validate(self, name, cert, key):
        purpose = "sslserver" if name == "hub" else "sslclient"
        require(cert.count(b"BEGIN CERTIFICATE") == 1 and b"PRIVATE KEY" not in cert, "bad leaf")
        command(OPENSSL, "verify", "-CAfile", self.ca, "-no-CApath", "-no-CAstore",
                "-purpose", purpose, data=cert)
        subject = command(OPENSSL, "x509", "-noout", "-subject", "-nameopt", "RFC2253", data=cert)
        require(subject.strip() == ("subject=CN=" + name).encode(), "wrong identity")
        pub = command(OPENSSL, "x509", "-noout", "-pubkey", data=cert)
        require(pub == command(OPENSSL, "pkey", "-pubout", data=key), "key mismatch")
        require(b"ML-DSA-65" in command(OPENSSL, "pkey", "-pubin", "-text", "-noout", data=pub),
                "expected ML-DSA-65")
        dates = command(OPENSSL, "x509", "-noout", "-dates", "-dateopt", "iso_8601", data=cert)
        import datetime
        start, end = [datetime.datetime.fromisoformat(line.split("=", 1)[1])
                      for line in dates.decode().splitlines()]
        require(0 < (end-start).total_seconds() <= 86400, "excessive certificate lifetime")

    def receive(self, msg):
        name = self.identity()
        require(name == msg["node"] and name != "ca", "unexpected destination")
        action = msg["action"]
        if action == "request":
            # An expired sealed leaf may identify a renewal request, but it
            # must never be republished to a running service.
            cert = self.load()["tls.cert.pem"]
            check = subprocess.run([OPENSSL, "x509", "-noout", "-checkend", str(RENEW_BEFORE)],
                                   input=cert, stdout=subprocess.DEVNULL, timeout=5)
            if check.returncode == 0:
                # Repair an interrupted publication including missing evidence keys.
                self.restore()
                return {}
            require(check.returncode == 1, "expiry check failed")
            key = command(OPENSSL, "genpkey", "-algorithm", "ML-DSA-65")
            csr = command(OPENSSL, "req", "-new", "-key", "/dev/stdin", "-subj", "/CN="+name, data=key)
            atomic(self.pending, key)
            return {"csr": csr.decode(), "previous": fingerprint(cert)}
        if action == "pin":
            require(name == "hub", "hub required")
            pins = json.loads(private(self.pins))
            peer, old, new = msg["peer"], msg["previous"], msg["next"]
            require(old in pins[peer] and re.fullmatch("[0-9a-f]{64}", new), "unregistered rotation")
            require(all(new not in group for group in pins.values()), "duplicate pin")
            pins[peer] = [old, new]
            atomic(self.pins, json.dumps(pins).encode())
            self.publish()
            return {}
        require(action == "activate", "unknown operation")
        cert, key = msg["cert"].encode(), private(self.pending)
        self.validate(name, cert, key)
        files = self.load()
        files.update({"tls.key.pem": key, "tls.cert.pem": cert})
        self.save(name, files)
        self.restore()
        self.pending.unlink()
        return {"active": fingerprint(cert)}

    def issue(self, name, csr, sans):
        require(self.identity() == "ca" and checked_id(name) != "ca", "issuer required")
        require(len(csr) <= 32768, "CSR too large")
        pub = command(OPENSSL, "req", "-verify", "-noout", "-pubkey", data=csr)
        require(b"ML-DSA-65" in command(OPENSSL, "pkey", "-pubin", "-text", "-noout", data=pub),
                "expected ML-DSA-65 CSR")
        ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        if name == "hub":
            entries = ["IP:127.0.0.1", "IP:::1", "DNS:localhost"]
            for item in sans:
                try:
                    entries.append("IP:" + str(ipaddress.ip_address(item)))
                except ValueError:
                    require(re.fullmatch("[a-zA-Z0-9.-]{1,253}", item), "invalid hub name")
                    entries.append("DNS:" + item)
            ext += "extendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join(entries)
        else:
            ext += "extendedKeyUsage=clientAuth"
        with tempfile.TemporaryDirectory(dir=self.run) as directory:
            work = Path(directory)
            atomic(work / "request", csr)
            atomic(work / "extensions", ext.encode())
            return command(OPENSSL, "x509", "-req", "-in", work / "request", "-subj", "/CN="+name,
                           "-CA", self.ca, "-CAkey", "/dev/stdin", "-days", "1",
                           "-set_serial", "0x01"+os.urandom(18).hex(), "-extfile", work / "extensions",
                           data=self.load()["ca.key.pem"])


def remote(node, **message):
    checked_id(node)
    data = json.dumps(dict(node=node, **message)).encode()
    result = command("/usr/bin/ssh", "-F", SSH, "-T", "-oBatchMode=yes",
                     "-oStrictHostKeyChecking=yes", "-oForwardAgent=no",
                     "-oClearAllForwardings=yes", "--", node,
                     "/usr/local/libexec/sentinel-lifecycle receive", data=data, timeout=45)
    require(len(result) <= 65536, "oversized renewal response")
    return json.loads(result)


def renew(issuer, node, sans, send=remote):
    req = send(node, action="request")
    if not req:
        return
    cert = issuer.issue(node, req["csr"].encode(), sans)
    digest = fingerprint(cert)
    if node != "hub":
        send("hub", action="pin", peer=node, previous=req["previous"], next=digest)

    reply = send(node, action="activate", cert=cert.decode())
    require(reply["active"] == digest, "activation failed")
    print("Renewed", node, digest)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="action", required=True)
    bootstrap = sub.add_parser("bootstrap")
    bootstrap.add_argument("name")
    bootstrap.add_argument("source", type=Path)
    sub.add_parser("restore")
    sub.add_parser("receive")
    sub.add_parser("renew")
    args = parser.parse_args()
    require(os.geteuid() == 0, "system credentials require root")
    require(len(Path("/proc/swaps").read_text().splitlines()) == 1,
            "disable swap before handling private keys")
    node = Node(ROOT, RUN, Path("/run/sentinel-fleet"))
    with (ROOT / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == "bootstrap":
            node.bootstrap(args.name, args.source)
        elif args.action == "restore":
            node.restore()
        elif args.action == "receive":
            print(json.dumps(node.receive(json.loads(sys.stdin.buffer.read(65537)))))
        else:
            plan = json.loads(private(Path("/etc/sentinel/renewal.json")))
            failures = []
            for name in plan["nodes"]:
                try:
                    renew(node, checked_id(name), plan["hub_names"])
                except Exception as error:
                    print("Renewal failed", name, type(error).__name__, file=sys.stderr)
                    failures.append(name)
            require(not failures, "failed renewals: " + ", ".join(failures))


if __name__ == "__main__":
    main()

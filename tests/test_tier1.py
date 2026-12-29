import runpy
import unittest
from pathlib import Path

validate = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/qualify-tier1.py"))["validate"]


class Qualification(unittest.TestCase):
    def setUp(self):
        self.pairs = {}
        self.peers = {}
        self.report = dict(generated_ms=40, components=dict(fleet_tls=dict(peers=self.peers)))
        for host in ("hub", "alpha", "beta"):
            row = dict(host=host, machine=host, certificate=host, backend="host+tpm2")
            self.pairs[host] = [dict(row, boot="old", observed_ms=10),
                                dict(row, boot="new", observed_ms=20)]
            if host != "hub":
                self.peers[host] = dict(certificate_sha256=host, hub_certificate_sha256="hub",
                                        observed_ms=30, protocol="TLSv1_3", hybrid=True, enforced=True,
                                        policy=dict(compat_mode=False), policy_restricted=False)

    def test_receipts(self):
        validate(self.pairs, self.report, 50)
        for change in (dict(boot="old"), dict(backend="host"), dict(certificate="unknown")):
            with self.assertRaises(ValueError):
                a, b = self.pairs["alpha"]
                validate(dict(self.pairs, alpha=[a, dict(b, **change)]), self.report, 50)
        for row in self.pairs["alpha"]:
            row["machine"] = "beta"
        with self.assertRaises(ValueError):
            validate(self.pairs, self.report, 50)

    def test_live_transport(self):
        for change in (dict(policy_restricted=True), dict(observed_ms=15), dict(hybrid=False),
                       dict(policy=dict(compat_mode=True)), dict(hub_certificate_sha256="other")):
            original = self.peers["beta"]
            self.peers["beta"] = dict(original, **change)
            with self.assertRaises(ValueError):
                validate(self.pairs, self.report, 50)
            self.peers["beta"] = original

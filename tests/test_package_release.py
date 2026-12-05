"""Release boundaries: source identity, private-file exclusion and CPU/ABI checks."""
from pathlib import Path
import contextlib
import hashlib
import importlib.util
import io
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("release_packager", Path(__file__).parents[1] / "scripts/package-release.py")
PACK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACK)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sentinel-release-test-")
        self.root = Path(self.temp.name)
        self.root_patch = patch.object(PACK, "ROOT", self.root)
        self.root_patch.start()
        for name, text in {
            "Cargo.toml": '[workspace.package]\nversion = "0.3.0"\n',
            "Cargo.lock": "# fixture\n",
            "LICENSE": "test license fixture\n",
            "README.md": "test release fixture\n",
            "deny.toml": "# fixture\n",
            "tests/test_ai_evaluation.py": "# fixture\n",
            "tests/fixtures/ai-triage-corpus.json": "{}\n",
            "docs/INSTALL.md": "test installation fixture\n",
            ".gitignore": "/docs/release-matrix/session.json\n",
        }.items():
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        self.git("init", "--quiet")
        self.git("add", ".")
        self.git("-c", "user.name=Release Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "fixture")

    def tearDown(self):
        self.root_patch.stop()
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, stderr=subprocess.DEVNULL)

    def build_fixture(self):
        folder = self.root / "artifacts/linux-x86_64"
        folder.mkdir(parents=True)
        binaries = {}
        for name in PACK.BINARIES:
            data = bytearray(64)
            data[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<H", data, 18, 62)
            p = folder / name
            p.write_bytes(bytes(data) + b"TEST ONLY GLIBC_2.35")
            binaries[name] = PACK.sha(p)
        source = PACK.source_description()
        proof = {"passed": True, "version": "0.3.0", "source": source, "targets": {
            "linux-x86_64": {"passed": True, "version": "0.3.0", "source_commit": source["commit"], "binaries": binaries}
        }}
        path = self.root / "validation.json"
        path.write_text(json.dumps(proof))
        return path, proof

    def package(self, path):
        argv = ["package-release.py", "--targets", "linux-x86_64", "--artifacts-dir", str(self.root / "artifacts"),
                "--validation", str(path), "--output-dir", str(self.root / "dist")]
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            PACK.main()

    def test_private_and_untracked_files_do_not_enter_public_source(self):
        hidden = self.root / "docs/release-matrix/session.json"
        hidden.parent.mkdir(parents=True)
        hidden.write_text('{"private_fixture":true}')
        (self.root / "docs/untracked-credential.txt").write_text("SYNTHETIC PRIVATE FIXTURE")
        names = {p.relative_to(self.root).as_posix() for p in PACK.public_files()}
        self.assertNotIn("docs/release-matrix/session.json", names)
        self.assertNotIn("docs/untracked-credential.txt", names)
        self.assertIn("tests/fixtures/ai-triage-corpus.json", names)
        self.assertIn("tests/test_ai_evaluation.py", names)
        self.assertIn("deny.toml", names)

    def test_dirty_source_cannot_be_bound_to_head(self):
        (self.root / "README.md").write_text("uncommitted change")
        with self.assertRaisesRegex(ValueError, "Commit release source"):
            PACK.source_description()

    def test_missing_required_fixture_cannot_be_packaged(self):
        self.git("rm", "tests/fixtures/ai-triage-corpus.json")
        self.git("-c", "user.name=Release Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "remove fixture")
        with self.assertRaisesRegex(ValueError, "Required release source missing"):
            PACK.source_description()

    def test_old_version_or_revision_is_rejected(self):
        source = PACK.source_description()
        for proof in (
            {"passed": True, "version": "0.2.0", "source": source},
            {"passed": True, "version": "0.3.0", "source": {**source, "commit": "0" * 40}},
        ):
            with self.subTest(proof=proof), self.assertRaises(ValueError):
                PACK.validate_source(proof, "0.3.0", source)

    def test_wrong_architecture_and_newer_glibc_are_rejected(self):
        self.build_fixture()
        p = self.root / "artifacts/linux-x86_64/sentineld"
        with self.assertRaisesRegex(ValueError, "wrong ELF architecture"):
            PACK.inspect_binary(p, "linux-aarch64")
        p.write_bytes(p.read_bytes() + b" GLIBC_2.38")
        with self.assertRaisesRegex(ValueError, "glibc2.35"):
            PACK.inspect_binary(p, "linux-x86_64")

    def test_target_identity_must_match_the_current_source(self):
        path, proof = self.build_fixture()
        proof["targets"]["linux-x86_64"]["source_commit"] = "0" * 40
        path.write_text(json.dumps(proof))
        with self.assertRaisesRegex(ValueError, "stale build identity"):
            self.package(path)

    def test_linux_only_archives_include_test_data_and_source_identity(self):
        path, proof = self.build_fixture()
        self.package(path)
        archives = sorted((self.root / "dist").glob("*.tar.gz"))
        self.assertEqual([p.name for p in archives], ["sentineld-0.3.0-linux-x86_64.tar.gz", "sentineld-0.3.0-source.tar.gz"])
        hashes = {p.name: PACK.sha(p) for p in archives}
        for archive in archives:
            with tarfile.open(archive) as tar:
                root = tar.getmembers()[0].name
                self.assertIn(root + "/tests/fixtures/ai-triage-corpus.json", tar.getnames())
                self.assertIn(root + "/LICENSE", tar.getnames())
                info = json.load(tar.extractfile(root + "/BUILD-INFO.json"))
                self.assertEqual(info["source"], proof["source"])
        self.package(path)
        self.assertEqual(hashes, {p.name: PACK.sha(p) for p in archives})


if __name__ == "__main__":
    unittest.main()

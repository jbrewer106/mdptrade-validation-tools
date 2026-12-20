#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Synthetic tests only. Set GITLEAKS_TEST_BIN to a verified pinned binary."""
import hashlib
import os
from pathlib import Path
import random
import string
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "secret-scan.py"
BINARY = os.environ.get("GITLEAKS_TEST_BIN")
ARCHIVE = os.environ.get("GITLEAKS_TEST_ARCHIVE")


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@invalid")
        self.git("config", "commit.gpgsign", "false")
        (self.repo / "example.txt").write_text("Clean fixture\n")
        self.base = self.commit()
        (self.repo / "example.txt").write_text("Clean fixture addition\n")
        self.head = self.commit()

    def git(self, *args):
        return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args],
                              cwd=self.repo, check=True, capture_output=True,
                              text=True).stdout.strip()

    def commit(self):
        self.git("add", "--", ".")
        self.git("commit", "-qm", "synthetic fixture")
        return self.git("rev-parse", "HEAD")

    def invoke(self, mode, *extra, input_text=None, cache=None):
        before = self.git("status", "--porcelain")
        refs = self.git("for-each-ref", "--format=%(objectname) %(refname)")
        args = [sys.executable, str(SCRIPT), "--mode", mode,
                "--scratch-root", str(self.scratch)]
        if mode in ("history", "replay"):
            args += ["--repo", str(self.repo)]
        args += list(cache or ("--binary", BINARY or "/bin/true"))
        result = subprocess.run(args + list(extra), input=input_text, text=True,
                                capture_output=True, timeout=90)
        self.assertEqual(before, self.git("status", "--porcelain"))
        self.assertEqual(refs, self.git("for-each-ref", "--format=%(objectname) %(refname)"))
        self.assertEqual(list(self.scratch.iterdir()), [])
        return result.returncode, result.stdout + result.stderr

    @staticmethod
    def fake():
        rng = random.Random(7021)
        return "gh" + "p_" + "".join(rng.choice(string.ascii_letters + string.digits)
                                     for _ in range(36))

    def test_wrong_binary(self):
        rc, out = self.invoke("stdin", input_text="Clean", cache=("--binary", "/bin/true"))
        self.assertEqual(rc, 2)
        self.assertIn("SHA-256 mismatch", out)

    def test_config_digest_mismatch(self):
        cfg = self.root / "config.toml"
        cfg.write_text("[extend]\nuseDefault = true\n")
        rc, out = self.invoke("stdin", "--config", str(cfg), "--config-sha256", "0" * 64,
                              input_text="Clean")
        self.assertEqual(rc, 2)
        self.assertIn("SHA-256 mismatch", out)

    def test_shallow_rejected(self):
        if not BINARY:
            self.skipTest("verified scanner needed")
        clone = self.root / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1",
                        self.repo.as_uri(), str(clone)], check=True, capture_output=True)
        self.repo = clone
        rc, out = self.invoke("history")
        self.assertEqual(rc, 2)
        self.assertIn("shallow repository", out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_replay_clean(self):
        rc, out = self.invoke("replay", "--base", self.base, "--head", self.head)
        self.assertEqual(rc, 0, out)
        self.assertIn("RESULT=PASS", out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_replay_finding(self):
        token = self.fake()
        (self.repo / "new.txt").write_text("Synthetic fixture " + token + "\n")
        head = self.commit()
        rc, out = self.invoke("replay", "--base", self.base, "--head", head)
        self.assertEqual(rc, 1, out)
        self.assertIn("RESULT=FINDINGS", out)
        self.assertNotIn(token, out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_history_with_deleted_finding_other_branch(self):
        original = self.git("branch", "--show-current")
        self.git("checkout", "-qb", "fixture-branch")
        p = self.repo / "example.txt"
        safe = p.read_text()
        token = self.fake()
        p.write_text(safe + "\nSynthetic fixture " + token + "\n")
        self.commit()
        p.write_text(safe)
        self.commit()
        self.git("checkout", "-q", original)
        rc, out = self.invoke("history")
        self.assertEqual(rc, 1, out)
        self.assertNotIn(token, out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_history_clean(self):
        rc, out = self.invoke("history")
        self.assertEqual(rc, 0, out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_history_range(self):
        rc, out = self.invoke("history", "--base", self.base, "--head", self.head)
        self.assertEqual(rc, 0, out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_directory_clean_and_finding(self):
        target = self.root / "target"
        target.mkdir()
        file = target / "untracked.txt"
        file.write_text("Clean fixture\n")
        rc, out = self.invoke("directory", "--directory", str(target))
        self.assertEqual(rc, 0, out)
        token = self.fake()
        file.write_text("Synthetic fixture " + token + "\n")
        rc, out = self.invoke("directory", "--directory", str(target))
        self.assertEqual(rc, 1, out)
        self.assertNotIn(token, out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_stdin_clean_and_finding(self):
        rc, out = self.invoke("stdin", input_text="Clean fixture\n")
        self.assertEqual(rc, 0, out)
        token = self.fake()
        rc, out = self.invoke("stdin", input_text="Synthetic fixture " + token + "\n")
        self.assertEqual(rc, 1, out)
        self.assertNotIn(token, out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_selected_config(self):
        cfg = self.root / "config.toml"
        cfg.write_text("[extend]\nuseDefault = true\n")
        sha = hashlib.sha256(cfg.read_bytes()).hexdigest()
        rc, out = self.invoke("stdin", "--config", str(cfg), "--config-sha256", sha,
                              input_text="Clean fixture\n")
        self.assertEqual(rc, 0, out)
        self.assertIn("VERIFIED CONFIG", out)

    @unittest.skipUnless(BINARY, "verified scanner needed")
    def test_sha256_git_history_and_replay(self):
        self.repo = self.root / "sha256-repo"
        self.repo.mkdir()
        self.git("init", "-q", "--object-format=sha256")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@invalid")
        self.git("config", "commit.gpgsign", "false")
        (self.repo / "example.txt").write_text("Clean fixture\n")
        base = self.commit()
        (self.repo / "example.txt").write_text("Clean addition\n")
        head = self.commit()
        self.assertEqual(len(head), 64)
        rc, out = self.invoke("history")
        self.assertEqual(rc, 0, out)
        rc, out = self.invoke("replay", "--base", base, "--head", head)
        self.assertEqual(rc, 0, out)

    @unittest.skipUnless(ARCHIVE, "verified archive needed")
    def test_cached_archive(self):
        rc, out = self.invoke("stdin", input_text="Clean fixture\n",
                              cache=("--archive", ARCHIVE))
        self.assertEqual(rc, 0, out)
        self.assertIn("VERIFIED ARCHIVE", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Security checks must refresh advisories even when a local cache exists."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class SecurityTargetsTest(unittest.TestCase):
    def run_targets(self, *, offline=False, cargo_exit=0):
        artifacts = ROOT / "artifacts"
        artifacts.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="security-targets-", dir=artifacts) as directory:
            work = Path(directory)
            cargo_home = work / "cargo-home"
            (cargo_home / "advisory-db" / ".git").mkdir(parents=True)
            (cargo_home / "advisory-dbs" / "cached" / ".git").mkdir(parents=True)
            log = work / "calls.log"
            cargo = work / "cargo"
            cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$SECURITY_TEST_LOG"\nexit "$SECURITY_TEST_EXIT"\n')
            cargo.chmod(0o755)
            environment = {
                **os.environ,
                "PATH": f"{work}{os.pathsep}{os.environ['PATH']}",
                "SECURITY_TEST_LOG": str(log),
                "SECURITY_TEST_EXIT": str(cargo_exit),
            }
            result = subprocess.run(
                ["make", "--no-print-directory", "security-rust",
                 f"LOCAL_CARGO_HOME={cargo_home}", f"SECURITY_OFFLINE={int(offline)}"],
                cwd=ROOT, env=environment, capture_output=True, text=True,
            )
            return result.returncode, log.read_text().splitlines()

    def test_cached_databases_still_refresh_by_default(self):
        code, calls = self.run_targets()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].startswith("audit --db "))
        self.assertTrue(calls[1].startswith("deny check advisories bans sources"))
        for call in calls:
            self.assertNotIn("--no-fetch", call)
            self.assertNotIn("--disable-fetch", call)
            self.assertNotIn("--stale", call)

    def test_offline_mode_requires_explicit_selection(self):
        code, calls = self.run_targets(offline=True)
        self.assertEqual(code, 0)
        self.assertIn("--no-fetch", calls[0])
        self.assertIn("--disable-fetch", calls[1])
        self.assertNotIn("--stale", " ".join(calls))

    def test_failed_audit_fails_the_target(self):
        code, calls = self.run_targets(cargo_exit=42)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()

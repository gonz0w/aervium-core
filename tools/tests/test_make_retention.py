# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the actual Make entry points with disposable checkouts and fake test payloads."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMPONENTS = ("core", "console", "conformance")


class MakeRetentionTests(unittest.TestCase):
    def test_test_targets_hold_failure_and_keep_independent_windows(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            home = base / "home"
            home.mkdir(mode=0o700)
            project = base / "checkout"
            (project / "tools").mkdir(parents=True)
            for name in ("retention.toml", "tools/storage_guard.py", "tools/retention.py",
                         "tools/run_retained.py"):
                shutil.copyfile(ROOT / name, project / name)
            for component in COMPONENTS:
                sub = "." if component == "core" else component
                check = project / sub
                fake = check / ".tools/venv/bin/python3"
                fake.parent.mkdir(parents=True)
                fake.write_text('#!/bin/sh\necho "fixture $*"\nexit "$FIXTURE_EXIT"\n')
                fake.chmod(0o700)
                shutil.copyfile(ROOT / sub / "Makefile", check / "Makefile")
                for code in ([17, 0, 0, 0, 0] if sub == "." else [17]):
                    result = subprocess.run(
                        ["make", "test"], cwd=check, capture_output=True, timeout=15,
                        env={"HOME": str(home), "PATH": os.environ["PATH"], "FIXTURE_EXIT": str(code)})
                    self.assertIn(b"fixture -m unittest discover -s tools/tests -v", result.stdout)
                    self.assertEqual(result.returncode == 0, code == 0, result.stderr)
            reports = {}
            for ledger in home.rglob("cycles.json"):
                rows = json.loads(ledger.read_bytes())["state"]["reports"]
                reports[rows[0]["suite"]] = rows
                self.assertEqual({f.name for f in ledger.parent.iterdir()},
                                 {"cycles.json"} | {r["id"] + ".log" for r in rows if not r["retired"]})
            self.assertEqual(set(reports), {component + "-tools" for component in COMPONENTS})
            for rows in reports.values():
                self.assertTrue(rows[0]["hold"])
                self.assertEqual(rows[0]["exit_code"], 17)
                self.assertFalse(rows[0]["retired"])
            self.assertEqual([r["retired"] for r in reports["core-tools"]],
                             [False, True, False, False, False])

    def test_recipe_coverage(self):
        suites = set()
        for component in COMPONENTS:
            root = ROOT if component == "core" else ROOT / component
            for line in (root / "Makefile").read_text().splitlines():
                if not line.startswith("\t"):
                    continue
                test_command = re.search(
                    r" -m unittest |sh tools/go.sh test (?!-c )|sh tools/go-quality.sh$|"
                    r"python3 tools/(?:go-focused|recovery-model)\.py", line)
                adapter = re.search(r"(?:^|\s)python3 -B (?:\.\./)?tools/run_retained\.py ([\w.-]+) -- ", line)
                if not test_command:
                    self.assertNotIn("run_retained.py", line)
                    continue
                self.assertIsNotNone(adapter, line)
                self.assertTrue(adapter[1].startswith(component + "-"))
                self.assertNotIn(adapter[1], suites)
                suites.add(adapter[1])
        self.assertGreater(len(suites), len(COMPONENTS))

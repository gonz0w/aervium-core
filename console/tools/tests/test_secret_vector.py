#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Keep credential-shaped values detectable without a scanner exception."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class SecretVectorTests(unittest.TestCase):
    def test_credential_shaped_literal_remains_detectable(self):
        fixture = ROOT / 'internal/console/testdata/sts-signing-vector.json'
        vector = json.loads(fixture.read_text())
        cases = [
            ('internal/console/testdata/vector.json', fixture.read_text(), 0),
            ('internal/console/sts_test.go', 'token = "' + vector['signature'] + '"', 1),
            ('internal/console/other.go', 'token = "' + vector['signature'] + '"', 1),
        ]
        for path, content, expected in cases:
            with self.subTest(path=path, expected=expected), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / path
                source.parent.mkdir(parents=True)
                source.write_text(content + '\n')
                report = root / 'scan-result.json'
                result = subprocess.run([
                    str(ROOT / '.tools/bin/gitleaks'), 'dir', '--redact=100', '--no-banner',
                    '--config', str(ROOT / '.gitleaks.toml'), '--report-format', 'json',
                    '--report-path', str(report), str(root),
                ], capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, expected)
                findings = json.loads(report.read_text())
                self.assertEqual(len(findings), expected)
                if findings:
                    self.assertEqual(findings[0]['RuleID'], 'generic-api-key')


if __name__ == '__main__':
    unittest.main()

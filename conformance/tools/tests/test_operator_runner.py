# SPDX-License-Identifier: BSD-3-Clause
"""A successful SDK report must not be published before failed teardown."""
import argparse
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('operator_audit', TOOLS / 'operator_audit.py')
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)
sys.modules.setdefault('operator_audit', AUDIT)
SPEC = importlib.util.spec_from_file_location('operator_runner', TOOLS / 'run-local-probe.py')
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class ReadySelector:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def register(self, *args):
        pass

    def select(self, **kwargs):
        return [True]


class FakeServer:
    def __init__(self, fixture, cleanup):
        self.fixture = fixture
        self.cleanup = cleanup
        self.stdout = io.StringIO(json.dumps({'bundle_path': str(fixture / 'credentials.json')}) + '\n')
        self.returncode = None
        self.signaled = False

    def poll(self):
        return self.returncode

    def send_signal(self, value):
        self.signaled = value == signal.SIGTERM

    def wait(self, timeout):
        self.returncode = 0
        if self.cleanup:
            self.fixture.rmdir()
        return 0


class OperatorRunnerTests(unittest.TestCase):
    def test_sdk_pass_is_published_only_after_cleanup(self):
        for cleanup in (False, True):
            with self.subTest(cleanup=cleanup), tempfile.TemporaryDirectory() as temp:
                fixture = Path(temp) / 'fixture'
                fixture.mkdir()
                server = FakeServer(fixture, cleanup)
                sdk = subprocess.CompletedProcess([], 0, json.dumps({'passed': True, 'cases': []}), '')
                args = argparse.Namespace(server=Path('/synthetic/server'), roles=False, iam=False, diagnostics=False)
                output = io.StringIO()
                with patch.object(RUNNER.subprocess, 'Popen', return_value=server), \
                     patch.object(RUNNER.subprocess, 'run', return_value=sdk), \
                     patch.object(RUNNER.selectors, 'DefaultSelector', ReadySelector), \
                     contextlib.redirect_stdout(output):
                    if cleanup:
                        self.assertEqual(RUNNER.run(args), 0)
                        self.assertTrue(json.loads(output.getvalue())['passed'])
                    else:
                        with self.assertRaises(RuntimeError):
                            RUNNER.run(args)
                        self.assertEqual(output.getvalue(), '')
                self.assertTrue(server.signaled)
                self.assertTrue(server.stdout.closed)


if __name__ == '__main__':
    unittest.main()

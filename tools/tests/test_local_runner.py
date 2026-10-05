# SPDX-License-Identifier: BSD-3-Clause
"""Guard credential inheritance and stale-PID safety in runner management."""
import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('local_runner', Path(__file__).resolve().parents[1] / 'local-runner.py')
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class LocalRunnerTests(unittest.TestCase):
    def test_host_credential_environment_and_agent_are_not_inherited(self):
        with patch.dict(RUNNER.os.environ, {'PATH': '/tools', 'AWS_PROFILE': 'private',
                                           'GH_TOKEN': 'private', 'GITHUB_TOKEN': 'private',
                                           'SSH_AUTH_SOCK': '/agent'}, clear=True):
            self.assertEqual(RUNNER.process_environment(), {'PATH': '/tools'})

    def test_reused_pid_is_not_treated_as_an_owned_listener(self):
        with patch.object(RUNNER.os, 'kill'), patch.object(RUNNER.subprocess, 'run',
                return_value=subprocess.CompletedProcess([], 0, stdout=b'/bin/unrelated')):
            self.assertFalse(RUNNER.alive(123, Path('/private/runner')))

    def test_owned_listener_is_recognized(self):
        with patch.object(RUNNER.os, 'kill'), patch.object(RUNNER.subprocess, 'run',
                return_value=subprocess.CompletedProcess([], 0, stdout=b'/bin/bash /private/runner/run.sh')):
            self.assertTrue(RUNNER.alive(123, Path('/private/runner')))

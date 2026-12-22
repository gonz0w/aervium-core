# SPDX-License-Identifier: BSD-3-Clause
"""Offline first-use regressions for the FreeBSD action's Python launcher."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class HostedFreeBSDHelperTests(unittest.TestCase):
    def test_first_use_and_recheck(self):
        launcher = Path(__file__).resolve().parents[1] / 'hosted-freebsd/aervium-verified-helper.py'
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            wrapper = root / launcher.name
            shutil.copyfile(launcher, wrapper)
            helper = root / 'anyvm.py'
            marker = root / 'executed'
            summary = root / 'summary'
            summary.write_text('Earlier step output\n')
            source = (b'from pathlib import Path\nimport sys, __main__\n'
                      b'assert __main__.__file__ == __file__ == sys.argv[0]\n'
                      b'Path(sys.argv[1]).write_text(sys.argv[2])\n')
            helper.write_bytes(source)
            expected = hashlib.sha256(source).hexdigest()

            def call(*args, digest=expected):
                env = dict(os.environ, AERVIUM_ANYVM_SHA256=digest, GITHUB_STEP_SUMMARY=str(summary))
                return subprocess.run([sys.executable, '-I', str(wrapper), *map(str, args)],
                                      env=env, capture_output=True, text=True)

            self.assertEqual(call('--verify-only', helper).returncode, 0)
            self.assertFalse(marker.exists())
            executable = Path('/proc/self/exe') if sys.platform == 'linux' else Path(sys.executable)
            executable_sha = hashlib.sha256(executable.read_bytes()).hexdigest()
            identity = f'{sys.implementation.name} {sys.version.split()[0]}, executable SHA-256 `{executable_sha}`'
            verified = f'Earlier step output\n\nAnyVM download verification used {identity}.\n'
            self.assertEqual(summary.read_text(), verified)
            helper.write_bytes(source + b'# changed after download verification\n')
            for args in [('--verify-only', helper), (helper, marker, 'bad')]:
                failed = call(*args)
                self.assertNotEqual(failed.returncode, 0)
                self.assertIn('SHA-256 verification failed', failed.stderr)
                self.assertFalse(marker.exists())
            helper.write_bytes(source)
            self.assertNotEqual(call(helper, marker, 'bad', digest='').returncode, 0)
            self.assertFalse(marker.exists())
            self.assertEqual(summary.read_text(), verified)
            result = call(helper, marker, 'verified')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(marker.read_text(), 'verified')
            self.assertEqual(summary.read_text(), verified + f'\nAnyVM launch used {identity}.\n')

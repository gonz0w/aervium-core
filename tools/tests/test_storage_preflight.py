# SPDX-License-Identifier: BSD-3-Clause
"""Storage limits use tiny deterministic source fixtures, not native workloads."""
import importlib.util
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cache', TOOLS / 'ci-cache.py')
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)

class StoragePreflightTests(unittest.TestCase):
    def test_cold_go_bootstrap_checks_capacity_before_download(self):
        import json
        import runpy
        import sys

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            tools = root / 'tools'
            tools.mkdir()
            bootstrap = tools / 'bootstrap-go.py'
            bootstrap.write_bytes((TOOLS / bootstrap.name).read_bytes())
            pins = {'version': 'fixture', 'artifacts': {'freebsd_amd64': {'url': 'unused', 'sha256': 'unused'}}}
            (tools / 'go-artifacts.json').write_text(json.dumps(pins))
            refusal = subprocess.CalledProcessError(23, 'storage preflight')
            with (
                patch('platform.system', return_value='FreeBSD'),
                patch('platform.machine', return_value='amd64'),
                patch('subprocess.run', side_effect=refusal) as preflight,
                patch('urllib.request.urlopen', side_effect=AssertionError('download before preflight')) as download,
                self.assertRaises(subprocess.CalledProcessError),
            ):
                runpy.run_path(str(bootstrap))
            preflight.assert_called_once_with(
                [sys.executable, '-B', str(tools / 'storage-preflight.py'), '--output', str((root / '.tools').resolve())],
                check=True,
            )
            download.assert_not_called()
            self.assertFalse((root / '.tools/go-stage').exists())

    def test_peak_counts_towards_budget(self):
        with patch.object(cache, 'allocated_bytes', return_value=19_000_000_000), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=2_000_000_000_000, free=900_000_000_000)):
            with self.assertRaisesRegex(ValueError, 'budget'):
                cache.storage_preflight([Path('.')])

    def test_reserve_after_peak(self):
        with patch.object(cache, 'allocated_bytes', return_value=0), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=2_000_000_000_000, free=201_000_000_000)):
            with self.assertRaisesRegex(ValueError, 'reserve'):
                cache.storage_preflight([Path('.')])

    def test_boundary_passes(self):
        with patch.object(cache, 'allocated_bytes', return_value=18_000_000_000), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=2_000_000_000_000, free=202_000_000_000)):
            cache.storage_preflight([Path('.')])

    def test_unavailable_measurement_fails_closed(self):
        with patch.object(cache, 'allocated_bytes', side_effect=OSError('unavailable')):
            with self.assertRaises(OSError):
                cache.storage_preflight([Path('.')])

    def test_isolated_import(self):
        import sys
        code = "import importlib.util; s=importlib.util.spec_from_file_location('cache', %r); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)" % str(TOOLS / 'ci-cache.py')
        subprocess.run([sys.executable, '-I', '-B', '-c', code], check=True, capture_output=True)

    def test_go_wrapper_keeps_stdout_machine_readable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / 'tools').mkdir()
            (root / 'tools/go.sh').write_bytes((TOOLS / 'go.sh').read_bytes())
            (root / 'tools/storage-preflight.py').write_text('print("cache_allocated_bytes=42")')
            (root / '.go-version').write_text('fixture')
            go = root / '.tools/go/bin/go'
            go.parent.mkdir(parents=True)
            go.write_text("""#!/bin/sh
case "$1" in
    version) echo 'go version gofixture fixture/arch' ;;
    test) echo '{"Action":"pass"}' ;;
esac
""")
            go.chmod(0o700)
            for args, expected in ((['version'], 'go version gofixture fixture/arch'),
                                   (['test', '-json'], '{"Action":"pass"}')):
                with self.subTest(args=args):
                    result = subprocess.run(['sh', 'tools/go.sh', *args], cwd=root, check=True,
                                            text=True, capture_output=True)
                    self.assertEqual(result.stdout.splitlines(), [expected])
                    self.assertIn('cache_allocated_bytes=42', result.stderr)

    def test_unavailable_second_output_cannot_disappear_from_accounting(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(FileNotFoundError):
                cache.storage_preflight([root, root / 'unavailable'])

    def test_go_wrapper_stops_before_go_on_preflight_failure(self):
        import os
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tools').mkdir()
            (root / '.tools/go/bin').mkdir(parents=True)
            (root / 'fakebin').mkdir()
            script = root / 'tools/go.sh'
            script.write_bytes((TOOLS / 'go.sh').read_bytes())
            marker = root / 'go-ran'
            go = root / '.tools/go/bin/go'
            go.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\n')
            go.chmod(0o700)
            python = root / 'fakebin/python3'
            python.write_text('#!/bin/sh\nexit 23\n')
            python.chmod(0o700)
            result = subprocess.run(['sh', str(script), 'test'], env={**os.environ, 'PATH': str(root / 'fakebin') + ':' + os.defpath}, capture_output=True)
            self.assertEqual(result.returncode, 23)
            self.assertFalse(marker.exists())

    def test_small_bsd_filesystem_uses_proportional_reserve(self):
        with patch.object(cache, 'allocated_bytes', return_value=0), patch.object(cache.shutil, 'disk_usage', return_value=SimpleNamespace(total=40_000_000_000, free=6_000_000_000)):
            cache.storage_preflight([Path('.')])

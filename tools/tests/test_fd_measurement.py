# SPDX-License-Identifier: BSD-3-Clause
"""Independent host-only candidate/source/stage failures; never starts a guest."""
import copy
import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

S = importlib.util.spec_from_file_location('fd_candidate', Path(__file__).resolve().parents[1] / 'fd-measurement.py')
F = importlib.util.module_from_spec(S); S.loader.exec_module(F)
S = importlib.util.spec_from_file_location('fd_builder', Path(__file__).resolve().parents[1] / 'catalog-builder.py')
B = importlib.util.module_from_spec(S); S.loader.exec_module(B)


class FDPlatformTests(unittest.TestCase):
    def test_exact_post_reboot_platform(self):
        expected = ['15.1-RELEASE-p8'] * 3 + ['FreeBSD:15:amd64']
        F.require_platform(expected)
        for index in range(3):
            for release in ('15.1-RELEASE-p7', '15.1-RELEASE-p9', '15.1-RELEASE-p08', ''):
                changed = expected.copy()
                changed[index] = release
                with self.subTest(index=index, release=release), self.assertRaises(ValueError):
                    F.require_platform(changed)
        for changed in (expected[:-1], expected + [''], expected[:3] + ['FreeBSD:15:arm64']):
            with self.assertRaises(ValueError):
                F.require_platform(changed)


class FDCandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for module in (F, F.H):
            p = patch.object(module, 'ROOT', self.root); p.start(); self.addCleanup(p.stop)
        for n in F.FIXED:
            p = self.root / n; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b'fixture\n')
        (self.root / 'tools/go-artifacts.json').write_text(json.dumps({'artifacts': {'darwin_arm64': {'sha256': 'a' * 64}}}))
        self.artifact = self.root / 'artifact.test'; self.artifact.write_bytes(b'INDEPENDENT SYNTHETIC ARTIFACT')
        self.pin = {'schema': 'aervium-native-fd-measurement-v1', 'source_commit': 'b' * 40,
                    'source_inventory': {n: F.digest(self.root / n) for n in F.FIXED},
                    'toolchain': {'version': 'go1.27.5', 'host': 'darwin/arm64', 'archive_sha256': 'a' * 64,
                                  'verified_files': 1, 'tree_sha256': 'c' * 64, 'go_sha256': 'd' * 64},
                    'generated': {'testmain_sha256': 'e' * 64}, 'build_argv': F.BUILD, 'build_environment': F.BUILD_ENV,
                    'target': 'freebsd/amd64', 'cgo_enabled': False,
                    'artifact': {'name': F.NAME, 'bytes': self.artifact.stat().st_size, 'sha256': F.digest(self.artifact)},
                    'guest_argv': [F.GUEST, *F.ARGS], 'expected_stdout_sha256': hashlib.sha256(F.OUTPUT).hexdigest(),
                    'native_executed': False, 'native_result': None, 'installed_tool_admission': None}
        p = self.root / F.PIN; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(json.dumps(self.pin))

    def test_synthetic_comparison_and_hostile_profiles(self):
        self.assertIsNone(F.validate(self.pin, self.artifact)['native_result'])
        changes = {'schema': 'foreign', 'source_commit': 'short', 'target': 'linux/amd64', 'cgo_enabled': True,
                   'build_argv': ['test', './...'], 'guest_argv': [F.GUEST, '-test.run=.'],
                   'expected_stdout_sha256': '0' * 64, 'native_executed': True, 'native_result': 'PASS', 'installed_tool_admission': True,
                   'generated': {}, 'source_inventory': {}, 'build_environment': {'GOAMD64': 'v4'}}
        for key, value in changes.items():
            p = copy.deepcopy(self.pin); p[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): F.validate(p, self.artifact)
        p = copy.deepcopy(self.pin); p['extra'] = 1
        with self.assertRaises(ValueError): F.validate(p, self.artifact)
        for size in (True, 0, F.CAP + 1):
            p = copy.deepcopy(self.pin); p['artifact']['bytes'] = size
            with self.assertRaises(ValueError): F.validate(p, self.artifact)

    def test_changed_alias_missing_and_escaped_inputs(self):
        for action in ('source', 'missing', 'runtime-receipt', 'escape', 'compiler', 'old-version', 'previous-patch', 'testmain', 'binary', 'binary-alias'):
            p = copy.deepcopy(self.pin); artifact = self.artifact
            if action == 'source': p['source_inventory']['go.mod'] = '0' * 64
            if action == 'missing': del p['source_inventory'][F.PLAN]
            if action == 'runtime-receipt': del p['source_inventory'][F.RUNTIME_RECEIPT]
            if action == 'escape': p['source_inventory']['../foreign'] = '0' * 64
            if action == 'compiler': p['toolchain']['archive_sha256'] = '0' * 64
            if action == 'old-version': p['toolchain']['version'] = 'go1.27.3'
            if action == 'previous-patch': p['toolchain']['version'] = 'go1.27.4'
            if action == 'testmain': p['generated']['testmain_sha256'] = 'not a digest'
            if action == 'binary': p['artifact']['sha256'] = '0' * 64
            if action == 'binary-alias': artifact = self.root / 'alias'; artifact.symlink_to(self.artifact)
            with self.subTest(action=action), self.assertRaises(ValueError): F.validate(p, artifact)

    def archive(self, mode='good'):
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode='w') as tar:
            for n in self.pin['source_inventory']:
                if mode == 'missing' and n == F.PLAN: continue
                b = (self.root / n).read_bytes() + (b'changed' if mode == 'changed' and n == F.PLAN else b'')
                item = tarfile.TarInfo(n); item.size = len(b); tar.addfile(item, io.BytesIO(b))
                if mode == 'duplicate' and n == F.PLAN: tar.addfile(item, io.BytesIO(b))
        return out.getvalue()

    def test_signed_source_bytes_and_signature_precede_vm_entry(self):
        calls = []
        class Custody:
            def run(inner, args):
                calls.append(args); return 0, self.archive(), b''
        F.load(self.artifact, Custody(), self.root / 'signers')
        self.assertIn('verify-commit', calls[0]); self.assertIn('merge-base', calls[1]); self.assertIn('archive', calls[2])
        for mode in ('missing', 'changed', 'duplicate'):
            with self.subTest(mode=mode), self.assertRaises(ValueError): F.archive_matches(self.archive(mode), self.pin['source_inventory'])

    def test_dirty_source_refuses_before_compiler_or_guest(self):
        with patch.object(F.subprocess, 'check_output', return_value=b' M source\n'), patch.object(F.H, 'toolchain', side_effect=AssertionError('compiler authenticated after dirty refusal')):
            with self.assertRaises(ValueError): F.build(self.root / 'build', self.root / 'unused.tar.gz')

    def test_changed_compiled_test_refuses_before_custody_or_guest(self):
        # Go includes other package tests in this binary even when the native
        # selector will not run them. A signed ancestor cannot excuse drift.
        name = 'internal/catalogprocess/child_worker_test.go'
        path = self.root / name
        path.write_bytes(b'original compiled test')
        self.pin['source_inventory'][name] = F.digest(path)
        (self.root / F.PIN).write_text(json.dumps(self.pin))
        F.validate(self.pin, self.artifact)
        path.write_bytes(b'changed compiled test')
        calls = []
        class Custody:
            def run(inner, args):
                calls.append(args)
                raise AssertionError('changed compiled test reached custody')
        with self.assertRaisesRegex(ValueError, 'FD source mismatch'):
            F.load(self.artifact, Custody(), self.root / 'signers')
        self.assertEqual(calls, [])

    def guest(self, mode='good'):
        outer = self
        class Guest:
            def __init__(inner): inner.calls = []
            def command(inner, command, data=None, seconds=120):
                inner.calls.append((command, data, seconds))
                if command.startswith('sha256'):
                    return 0, ((outer.pin['artifact']['sha256'] if mode != 'hash' else '0' * 64) + '\n').encode(), b''
                if command.startswith('exec'):
                    if mode == 'timeout': raise ValueError('owned deadline')
                    if mode == 'mutate': (outer.root / F.PLAN).write_bytes(b'changed')
                    if mode == 'exit': return 1, F.OUTPUT, b''
                    return 0, (F.OUTPUT if mode != 'skip' else b'PASS\n'), (b'error' if mode == 'stderr' else b'')
                return 0, b'', b''
        return Guest()

    def test_fixed_noclobber_root_command_and_complete_output(self):
        g = self.guest(); result = F.execute(g, self.artifact, self.pin)
        self.assertEqual(len(g.calls), 3); self.assertIn('test ! -e ' + F.GUEST, g.calls[0][0])
        self.assertEqual(g.calls[0][1], self.artifact.read_bytes())
        self.assertEqual(g.calls[-1][0], 'exec /usr/sbin/chroot -u 0 -g 0 -G 0 / /usr/bin/env -i -C / PATH=/usr/bin:/bin LANG=C LC_ALL=C ' + F.GUEST + ' ' + ' '.join(F.ARGS))
        self.assertEqual(g.calls[-1][2], 30); self.assertTrue(result['local_measurement_pass']); self.assertFalse(result['native_catalog'])

    def test_skips_partial_outputs_stderr_timeouts_and_changes_never_pass(self):
        for mode in ('hash', 'skip', 'stderr', 'timeout', 'exit', 'mutate'):
            with self.subTest(mode=mode), self.assertRaises(ValueError): F.execute(self.guest(mode), self.artifact, self.pin)

    def test_fd_runtime_refresh_does_not_select_new_packages_in_other_modes(self):
        refreshed = B.expected_runtime(B.runtime_receipt('measure-fd'))
        historical = B.expected_runtime(B.runtime_receipt('prepare'))
        for name in ('postgresql18-client', 'postgresql18-server'):
            self.assertEqual(refreshed[name]['version'], '18.7')
            self.assertEqual(historical[name]['version'], '18.6')
            self.assertNotEqual(refreshed[name]['archive']['sha256'], historical[name]['archive']['sha256'])
        fields = ('name', 'version', 'origin', 'arch', 'options', 'deps', 'shlibs_required', 'filename')
        for name in ('icu', 'libedit'):
            for field in fields:
                default = {} if field in ('options', 'deps') else None
                self.assertEqual(refreshed[name].get(field, default), historical[name].get(field, default))
            for field in ('sha256', 'bytes'):
                self.assertEqual(refreshed[name]['archive'][field], historical[name]['archive'][field])
        for mode in ('measure-packet', 'collect-full'):
            self.assertEqual(B.expected_runtime(B.runtime_receipt(mode)), historical)

    def test_fd_preboot_refusal_and_prepare_mode_separation(self):
        for mode in ('measure-fd', 'prepare'):
            args = SimpleNamespace(private_output=self.root / mode, mode=mode, measurement_artifact=self.artifact,
                                   allowed_signers=self.root / 'signers', packages=self.root)
            def refuse(*args):
                self.assertEqual(args[-1], self.root / 'signers'); raise ValueError('unreviewed fixed candidate')
            fake = SimpleNamespace(load=refuse)
            loader = patch.object(B, 'fd_module', return_value=fake) if mode == 'measure-fd' else patch.object(B, 'fd_module', side_effect=AssertionError('prepare entered FD stage'))
            with loader, patch.object(B, 'host_binding', return_value={'candidate': 'b' * 40, 'sources': {}}), patch.object(B, 'archives', side_effect=ValueError('no archives')), patch.object(B, 'fixed_module', side_effect=AssertionError('VM started')):
                result = B.prepare(args)
            self.assertFalse(result['passed']); self.assertFalse(result['guest_booted']); self.assertTrue(result['joined'])
            self.assertIsNone(result['fd_measurement']); self.assertIsNone(result['packet_measurement'])

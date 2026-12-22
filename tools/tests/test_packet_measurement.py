# SPDX-License-Identifier: BSD-3-Clause
"""Host-only negative candidate admission and exact stage composition tests."""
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

S = importlib.util.spec_from_file_location('packet_measurement', Path(__file__).resolve().parents[1] / 'packet-measurement.py')
P = importlib.util.module_from_spec(S); S.loader.exec_module(P)
S = importlib.util.spec_from_file_location('packet_builder', Path(__file__).resolve().parents[1] / 'catalog-builder.py')
B = importlib.util.module_from_spec(S); S.loader.exec_module(B)


class PacketCandidateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.artifact = self.root / 'artifact.test'; self.artifact.write_bytes(b'SYNTHETIC binary')
        self.patch = patch.object(P, 'ROOT', self.root); self.patch.start(); self.addCleanup(self.patch.stop)
        for n in P.FIXED:
            path = self.root / n; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(b'fixture\n')
        tool = self.root / 'tools/go-artifacts.json'
        tool.write_text(json.dumps({'artifacts': {'darwin_arm64': {'sha256': 'a' * 64}}}))
        self.pin = {'schema': 'aervium-native-packet-measurement-v1', 'source_commit': 'b' * 40,
                    'source_inventory': {n: P.digest(self.root / n) for n in P.FIXED},
                    'toolchain': {'version': 'go1.27.5', 'host': 'darwin/arm64', 'archive_sha256': 'a' * 64,
                                  'verified_files': 1, 'tree_sha256': 'c' * 64, 'go_sha256': 'd' * 64},
                    'generated': {}, 'build_argv': P.BUILD, 'target': 'freebsd/amd64', 'cgo_enabled': False,
                    'artifact': {'name': P.NAME, 'bytes': self.artifact.stat().st_size, 'sha256': P.digest(self.artifact)},
                    'guest_argv': [P.GUEST, *P.ARGS], 'expected_stdout_sha256': hashlib.sha256(P.OUTPUT).hexdigest(),
                    'native_executed': False, 'native_result': None, 'installed_tool_admission': None}
        pinfile = self.root / P.PIN; pinfile.parent.mkdir(parents=True, exist_ok=True); pinfile.write_text(json.dumps(self.pin))

    def test_exact_synthetic_pin_is_only_comparison_not_native_result(self):
        self.assertEqual(P.validate(self.pin, self.artifact)['native_result'], None)

    def test_unknown_missing_wrong_build_command_binary_and_native_claims_refused(self):
        changes = [('target', 'linux/amd64'), ('cgo_enabled', True), ('build_argv', ['test', './...']),
                   ('guest_argv', [P.GUEST, '-test.run=.']), ('native_executed', True), ('native_result', 'PASS'),
                   ('installed_tool_admission', True), ('schema', 'foreign'), ('source_commit', 'x'),
                   ('expected_stdout_sha256', '0' * 64)]
        for key, value in changes:
            pin = copy.deepcopy(self.pin); pin[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): P.validate(pin, self.artifact)
        pin = copy.deepcopy(self.pin); pin['extra'] = 1
        with self.assertRaises(ValueError): P.validate(pin, self.artifact)
        for row in ({'name': P.NAME, 'bytes': True, 'sha256': '0' * 64},
                    {'name': P.NAME, 'bytes': P.CAP + 1, 'sha256': '0' * 64},
                    {'name': P.NAME, 'bytes': 1, 'sha256': '0' * 64},
                    {'name': '../foreign', 'bytes': 1, 'sha256': '0' * 64}):
            pin = copy.deepcopy(self.pin); pin['artifact'] = row
            with self.assertRaises(ValueError): P.validate(pin, self.artifact)

    def test_changed_missing_foreign_alias_source_and_toolchain_refused(self):
        for action in ('changed', 'missing', 'escape', 'alias', 'toolchain', 'old-version', 'previous-patch'):
            pin = copy.deepcopy(self.pin)
            if action == 'changed': pin['source_inventory']['go.mod'] = '0' * 64
            if action == 'missing': del pin['source_inventory'][P.PLAN]
            if action == 'escape': pin['source_inventory']['../outside'] = '0' * 64
            if action == 'alias':
                path = self.root / 'alias'; path.symlink_to(self.artifact); pin['source_inventory']['alias'] = P.digest(self.artifact)
            if action == 'toolchain': pin['toolchain']['archive_sha256'] = '0' * 64
            if action == 'old-version': pin['toolchain']['version'] = 'go1.27.3'
            if action == 'previous-patch': pin['toolchain']['version'] = 'go1.27.4'
            with self.subTest(action=action), self.assertRaises(ValueError): P.validate(pin, self.artifact)

    def test_binary_mutation_and_symlink_refused(self):
        alias = self.root / 'binary.alias'; alias.symlink_to(self.artifact)
        with self.assertRaises(ValueError): P.validate(self.pin, alias)
        self.artifact.write_bytes(b'changed')
        with self.assertRaises(ValueError): P.validate(self.pin, self.artifact)

    def archive(self, changed=False):
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode='w') as tar:
            for n in self.pin['source_inventory']:
                data = (self.root / n).read_bytes()
                if changed and n == P.PLAN: data += b'changed'
                item = tarfile.TarInfo(n); item.size = len(data); tar.addfile(item, io.BytesIO(data))
        return output.getvalue()

    def test_signed_ancestor_and_actual_git_blob_bytes_both_required(self):
        calls = []
        class Custody:
            def run(inner, argv):
                calls.append(argv)
                return 0, self.archive(), b''
        P.load(self.artifact, Custody())
        self.assertIn('merge-base', calls[0]); self.assertIn('archive', calls[1])
        class Wrong:
            def run(inner, argv): return 0, self.archive(changed=True), b''
        with self.assertRaises(ValueError): P.load(self.artifact, Wrong())

    def guest(self, mode='good'):
        outer = self
        class Guest:
            def __init__(inner): inner.calls = []
            def command(inner, script, data=None, seconds=120):
                inner.calls.append((script, data, seconds))
                if script.startswith('sha256'):
                    return 0, ((outer.pin['artifact']['sha256'] if mode != 'hash' else '0' * 64) + '\n').encode(), b''
                if script.startswith('exec'):
                    if mode == 'mutate': (outer.root / P.PLAN).write_bytes(b'changed')
                    if mode == 'timeout': raise ValueError('owned command expired')
                    if mode == 'credential': return 1, b'', b'chroot: setgroups: synthetic refusal\n'
                    if mode == 'native-exit': return 1, P.OUTPUT, b''
                    return 0, (P.OUTPUT if mode != 'output' else b'PASS\n'), (b'error' if mode == 'stderr' else b'')
                return 0, b'', b''
        return Guest()

    def test_exact_upload_hash_dispatch_output_and_no_broad_command(self):
        g = self.guest(); r = P.execute(g, self.artifact, self.pin)
        self.assertEqual(len(g.calls), 3); self.assertEqual(g.calls[0][1], self.artifact.read_bytes())
        self.assertIn('test ! -e ' + P.GUEST, g.calls[0][0]); self.assertEqual(g.calls[-1][2], 30)
        self.assertEqual(g.calls[-1][0], 'exec /usr/sbin/chroot -u 0 -g 0 -G 0 / /usr/bin/env -i -C / PATH=/usr/bin:/bin LANG=C LC_ALL=C ' + P.GUEST + ' ' + ' '.join(P.ARGS))
        self.assertTrue(r['local_measurement_pass']); self.assertFalse(r['native_catalog'])

    def test_output_hash_stderr_timeout_or_changed_sources_never_pass(self):
        for mode in ('hash', 'output', 'stderr', 'timeout', 'mutate'):
            with self.subTest(mode=mode), self.assertRaises(ValueError): P.execute(self.guest(mode), self.artifact, self.pin)

    def test_credential_selection_and_native_exit_refuse_once_without_fallback(self):
        for mode in ('credential', 'native-exit'):
            g = self.guest(mode)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                P.execute(g, self.artifact, self.pin)
            self.assertEqual(len(g.calls), 3)
            self.assertEqual(sum(script.startswith('exec ') for script, _, _ in g.calls), 1)
            self.assertEqual(g.calls[-1][2], 30)

    def test_preboot_refusal_does_not_call_vm_factory(self):
        args = SimpleNamespace(private_output=self.root / 'private-attempt', mode='measure-packet',
                               measurement_artifact=self.artifact, allowed_signers=self.root / 'signers')
        fake = SimpleNamespace(load=lambda *_: (_ for _ in ()).throw(ValueError('unreviewed candidate')))
        with patch.object(B, 'host_binding', return_value={'candidate': 'b' * 40, 'sources': {}}), patch.object(B, 'packet_module', return_value=fake), patch.object(B, 'fixed_module', side_effect=AssertionError('VM started')):
            result = B.prepare(args)
        self.assertFalse(result['passed']); self.assertFalse(result['guest_booted']); self.assertTrue(result['joined'])
        self.assertIsNone(result['packet_measurement'])

    def test_standalone_prepare_has_no_measurement_module_entry(self):
        args = SimpleNamespace(private_output=self.root / 'standalone', mode='prepare', packages=self.root, allowed_signers=self.root / 'signers')
        with patch.object(B, 'host_binding', return_value={'candidate': 'b' * 40, 'sources': {}}), patch.object(B, 'archives', side_effect=ValueError('no inputs')), patch.object(B, 'packet_module', side_effect=AssertionError('measurement enabled')):
            result = B.prepare(args)
        self.assertIsNone(result['packet_measurement']); self.assertFalse(result['guest_booted'])

    def test_post_teardown_source_removal_retains_failed_status_instead_of_raising(self):
        binding = {'sources': {'go.mod': P.digest(self.root / 'go.mod')}}
        with patch.object(B, 'ROOT', self.root):
            self.assertTrue(B.binding_unchanged(binding))
            (self.root / 'go.mod').unlink()
            self.assertFalse(B.binding_unchanged(binding))
            self.assertFalse(B.binding_unchanged(None))

# SPDX-License-Identifier: BSD-3-Clause
"""Failure/redaction and candidate-integrity regressions for native evidence."""
import hashlib
import importlib.util
import io
import json
import subprocess
import tempfile
import tarfile
import unittest
import yaml
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
from urllib.parse import unquote

SPEC = importlib.util.spec_from_file_location('native_evidence', Path(__file__).resolve().parents[1] / 'native-evidence.py')
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


SDK_LABEL = 'root v1.47.3 / IAM v1.64.4 / STS v1.51.4'


class NativeEvidenceTests(unittest.TestCase):
    def test_upgrade_build_accepts_exact_old_or_new_command_without_editing_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ('aervium-dev', 'bsdcloud-dev'):
                path = root / 'cmd' / name / 'main.go'
                path.parent.mkdir(parents=True)
                path.write_text('package main\n')
                self.assertEqual(NATIVE.developer_package(root), './cmd/' + name)
                path.unlink()
            with self.assertRaises(NATIVE.GateError):
                NATIVE.developer_package(root)
            for name in ('aervium-dev', 'bsdcloud-dev'):
                (root / 'cmd' / name / 'main.go').write_text('package main\n')
            with self.assertRaises(NATIVE.GateError):
                NATIVE.developer_package(root)

    def test_guest_distinguishes_shell_smoke_from_toolchain_failure(self):
        secret = 'ghp_' + 'x' * 32
        for failing_script, expected_phase in (
                ('tools/bsd-foundation-smoke.sh', 'guest-foundation-smoke'),
                ('tools/bootstrap-go.py', 'guest-toolchain-bootstrap')):
            with self.subTest(script=failing_script), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                private = root / '.tools/native-private'
                (private / 'packages').mkdir(parents=True)
                (private / 'packages/test.tgz').write_bytes(b'package')
                (private / 'patch-method').write_text('syspatch')
                (root / '.tools/native-input.json').write_text(
                    json.dumps({'core': {'sha': 'a' * 40}, 'conformance': None,
                                'previous_core': None}))

                def capture(argv, *args, **kwargs):
                    if failing_script in argv:
                        raise NATIVE.GateError(secret)
                    return ''

                with patch.object(NATIVE, 'ROOT', root), \
                        patch.object(NATIVE.platform, 'system', return_value='OpenBSD'), \
                        patch.object(NATIVE.platform, 'machine', return_value='amd64'), \
                        patch.object(NATIVE, 'verify_snapshot'), \
                        patch.object(NATIVE, 'capture', side_effect=capture), \
                        patch.object(NATIVE.sys, 'argv',
                                     ['native-evidence.py', 'guest', '--os', 'OpenBSD']), \
                        patch.object(NATIVE.sys, 'stderr', new_callable=io.StringIO) as output:
                    self.assertEqual(NATIVE.main(), 1)
                text = output.getvalue()
                self.assertNotIn(secret, text)
                receipt = NATIVE.diagnostic_summary(json.loads(
                    text.splitlines()[0][len(NATIVE.DIAGNOSTIC_PREFIX):]))
                self.assertEqual(receipt, {'phase': expected_phase,
                                          'exception': 'GateError', 'errno': None})

    def test_workspace_receipt_accepts_only_fixed_topology_and_bounded_capacity(self):
        safe = {'kind': 'private-persistent-home-filesystem',
                'candidate_path_mapping': 'common-prefix-directory-alias',
                'total_bytes': 100 << 30, 'available_bytes_before_transfer': 90 << 30,
                'minimum_available_bytes': 4 << 30}
        self.assertEqual(NATIVE.workspace_summary(safe), safe)
        for value in (None, {**safe, 'path': '/private/secret'},
                      {**safe, 'kind': 'private secret'}, {**safe, 'candidate_path_mapping': []},
                      {**safe, 'available_bytes_before_transfer': True},
                      {**safe, 'available_bytes_before_transfer': 1 << 30},
                      {**safe, 'total_bytes': 1 << 60},
                      {**safe, 'total_bytes': 5 << 30},
                      {**safe, 'minimum_available_bytes': 0}):
            with self.subTest(value=value), self.assertRaises(NATIVE.GateError):
                NATIVE.workspace_summary(value)

    def test_main_exports_exception_kind_and_errno_without_private_arguments(self):
        secret = 'AK' + 'IA' + 'A' * 16
        errors = (
            (NATIVE.GateError(secret), 'GateError', None),
            (OSError(28, secret, '/private/' + secret), 'OSError', 28),
            (json.JSONDecodeError(secret, secret, 0), 'JSONDecodeError', None),
            (UnicodeDecodeError('utf-8', secret.encode(), 0, 1, secret), 'UnicodeError', None),
            (KeyError(secret), 'KeyError', None), (TypeError(secret), 'TypeError', None),
            (ValueError(secret), 'ValueError', None), (MemoryError(secret), 'MemoryError', None),
            (subprocess.TimeoutExpired(secret, 4500, output=secret), 'TimeoutExpired', None),
        )
        for error, kind, number in errors:
            with self.subTest(kind=kind), patch.object(NATIVE, 'PHASE', 'guest-sdk-tests-build'), \
                    patch.object(NATIVE.sys, 'argv', ['native-evidence.py', 'guest', '--os', 'OpenBSD']), \
                    patch.object(NATIVE, 'guest', side_effect=error), \
                    patch.object(NATIVE.sys, 'stderr', new_callable=io.StringIO) as output:
                self.assertEqual(NATIVE.main(), 1)
                text = output.getvalue()
                self.assertNotIn(secret, text)
                self.assertNotIn('/private', text)
                line = text.splitlines()[0]
                safe = NATIVE.diagnostic_summary(json.loads(line[len(NATIVE.DIAGNOSTIC_PREFIX):]))
                self.assertEqual(safe, {'phase': 'guest-sdk-tests-build', 'exception': kind, 'errno': number})
        with patch.object(NATIVE, 'PHASE', secret):
            self.assertEqual(NATIVE.exception_diagnostic(ValueError(secret)),
                             {'phase': 'unknown', 'exception': 'ValueError', 'errno': None})

    def test_ssh_accepts_only_bounded_fixed_exception_metadata(self):
        secret = 'ghp_' + 'x' * 32
        safe = {'phase': 'guest-sdk-tests-build', 'exception': 'OSError', 'errno': 28}
        malformed = (
            {**safe, 'Output': secret}, {**safe, 'phase': secret},
            {**safe, 'exception': secret}, {**safe, 'exception': []},
            {**safe, 'errno': True}, {**safe, 'errno': 1000},
            {**safe, 'exception': 'ValueError'}, {**safe, 'phase': 'host-guest-execution'},
        )
        for value in (*malformed, safe):
            with self.subTest(value=value), patch.object(NATIVE, 'PHASE', 'host-guest-execution'), \
                    patch.object(NATIVE.sys, 'stderr', new_callable=io.StringIO) as output:
                raw = (secret + '\nNative evidence reason: ' + secret + '\n'
                       + NATIVE.DIAGNOSTIC_PREFIX + json.dumps(value) + '\n').encode()
                result = SimpleNamespace(returncode=1, stdout=secret.encode(), stderr=raw)
                with patch.object(NATIVE.subprocess, 'run', return_value=result), \
                        self.assertRaises(NATIVE.GateError) as caught:
                    NATIVE.ssh('OpenBSD', secret)
                expected = safe if value == safe else None
                self.assertEqual(caught.exception.diagnostic, expected)
                self.assertNotIn(secret, output.getvalue())
                if expected is None:
                    self.assertEqual(output.getvalue(), '')
        large = (NATIVE.DIAGNOSTIC_PREFIX + json.dumps(safe) + ' ' * 600).encode()
        self.assertIsNone(NATIVE.guest_diagnostic(large))
        self.assertIsNone(NATIVE.guest_diagnostic(
            (NATIVE.DIAGNOSTIC_PREFIX + json.dumps(safe)).encode() + b'\n' + b'x' * 8192))

    def test_guest_failure_retains_source_bound_receipt_when_command_receipt_unavailable(self):
        secret = 'AK' + 'IA' + 'A' * 16
        diagnostic = {'phase': 'guest-sdk-tests-build', 'exception': 'OSError', 'errno': 28}
        valid = {'command_kind': 'go-test', 'exit_code': 1, 'command_deadline_exceeded': False,
                 'go_package_deadline_exceeded': True,
                 'terminal_tests': {'pass': 12, 'skip': 6, 'fail': 0}, 'failed_top_level_tests': []}
        for retrieval in ('missing', 'invalid', 'oversized', 'unreachable', 'valid', 'host-error'):
            with self.subTest(retrieval=retrieval), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / '.tools').mkdir()
                (root / 'tools').mkdir()
                data = root / 'vm'; data.mkdir()
                (data / 'openbsd-7.9.qcow2').write_bytes(b'image')
                pins = {'openbsd': {'qcow2_sha256': 'd' * 64,
                                   'assets': {'openbsd-7.9.qcow2.zst': {'sha256': 'e' * 64}}}}
                (root / 'tools/local-bsd-images.json').write_text(json.dumps(pins))
                manifest = {'core': {'sha': 'a' * 40}, 'conformance': {'sha': 'b' * 40},
                            'previous_core': {'sha': 'c' * 40}}
                (root / '.tools/native-input.json').write_text(json.dumps(manifest))
                failure = (OSError(5, secret) if retrieval == 'host-error'
                           else NATIVE.GateError('native SSH command failed'))
                if retrieval != 'host-error':
                    failure.diagnostic = diagnostic
                boots = iter((b'before', b'after'))

                def transport(os_name, command, **kwargs):
                    if command == '/sbin/sysctl -n kern.boottime':
                        return SimpleNamespace(returncode=0, stdout=next(boots))
                    if command.startswith('export PATH='):
                        raise failure
                    if 'command-failure.json' in command:
                        if retrieval == 'unreachable':
                            raise OSError(5, secret)
                        body = (json.dumps(valid).encode() if retrieval == 'valid'
                                else b'x' * 65537 if retrieval == 'oversized'
                                else json.dumps({**valid, 'Output': secret}).encode())
                        return SimpleNamespace(returncode=1 if retrieval == 'missing' else 0, stdout=body)
                    return SimpleNamespace(returncode=0, stdout=b'')

                args = SimpleNamespace(os='OpenBSD', vm_data=data, local=True,
                                       conformance=root / 'conformance', previous_core=root / 'previous')
                with patch.object(NATIVE, 'ROOT', root), patch.object(NATIVE, 'SSH_CONFIG', root / 'ssh'), \
                        patch.object(NATIVE, 'digest', return_value='d' * 64), \
                        patch.object(NATIVE, 'capture', return_value='QEMU version test'), \
                        patch.object(NATIVE, 'transfer'), patch.object(NATIVE, 'ssh', side_effect=transport), \
                        patch.object(NATIVE.time, 'sleep'), \
                        self.assertRaises(OSError if retrieval == 'host-error' else NATIVE.GateError) as caught:
                    NATIVE.execute(args)
                self.assertIs(caught.exception, failure)
                path = root / '.tools/native-failures/openbsd.json'
                text = path.read_text(); receipt = json.loads(text)
                self.assertNotIn(secret, text)
                self.assertFalse(receipt['passed'])
                self.assertEqual(receipt['core_sha'], 'a' * 40)
                self.assertEqual(receipt['conformance_sha'], 'b' * 40)
                self.assertEqual(receipt['diagnostic'], None if retrieval == 'host-error' else diagnostic)
                self.assertEqual(receipt['host_diagnostic'],
                                 {'phase': 'host-guest-execution',
                                  'exception': 'OSError' if retrieval == 'host-error' else 'GateError',
                                  'errno': 5 if retrieval == 'host-error' else None})
                self.assertEqual(receipt['failure'], valid if retrieval == 'valid' else None)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_freebsd_staging_publishes_only_a_verified_baseline(self):
        target = NATIVE.HOSTED_TARGETS['FreeBSD']
        hashes = {'qcow2_sha256': hashlib.sha256(b'disk').hexdigest(),
                  'image_archive_sha256': hashlib.sha256(b'archive').hexdigest()}
        for archive, disk in ((b'wrong', b'disk'), (b'archive', b'wrong'), (b'archive', b'disk')):
            with self.subTest(archive=archive, disk=disk), tempfile.TemporaryDirectory() as temp:
                data = Path(temp)
                programs = []

                def run(argv, **kwargs):
                    programs.append(argv[0])
                    if argv[0] == 'curl':
                        Path(argv[argv.index('--output') + 1]).write_bytes(archive)
                    elif argv[0] == 'zstd':
                        kwargs['stdout'].write(disk)
                    else:
                        self.fail('unexpected staging command')

                with patch.dict(target, hashes), patch.object(NATIVE.subprocess, 'run', side_effect=run):
                    if archive == b'archive' and disk == b'disk':
                        NATIVE.stage_freebsd_image(data)
                        image = data / 'freebsd/v2.2.9/freebsd-15.1-zfs.qcow2'
                        self.assertEqual(image.read_bytes(), disk)
                        profile = image.with_suffix('.profile.json')
                        self.assertTrue(profile.is_file(), 'launch profile must be staged beside the disk')
                        self.assertEqual(NATIVE.digest(profile), target['launch_profile_sha256'])
                        self.assertEqual(profile.stat().st_mode & 0o777, 0o400)
                        self.assertEqual(image.stat().st_mode & 0o777, 0o400)
                    else:
                        with self.assertRaises(NATIVE.GateError):
                            NATIVE.stage_freebsd_image(data)
                        self.assertEqual(list(data.iterdir()), [])
                self.assertEqual(programs, ['curl', 'zstd'] if archive == b'archive' else ['curl'])

    def test_freebsd_staging_refuses_changed_bundled_profile_before_download(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'tools/hosted-freebsd/freebsd-15.1-zfs.profile.json'
            source.parent.mkdir(parents=True)
            source.write_bytes(b'{}')
            data = root / 'vm'
            data.mkdir()
            with patch.object(NATIVE, 'ROOT', root), patch.object(NATIVE.subprocess, 'run') as run:
                with self.assertRaisesRegex(NATIVE.GateError, 'launch profile checksum mismatch'):
                    NATIVE.stage_freebsd_image(data)
                run.assert_not_called()
            self.assertEqual(list(data.iterdir()), [])

    def test_hosted_freebsd_checks_disk_and_profile_before_guest_contact(self):
        pins = {'anyvm_sha256': hashlib.sha256(b'helper').hexdigest(),
                'qcow2_sha256': hashlib.sha256(b'disk').hexdigest(),
                'launch_profile_sha256': hashlib.sha256(b'profile').hexdigest()}
        for disk_bytes, profile_bytes, error in (
                (b'wrong', b'profile', 'baseline'),
                (b'disk', None, 'launch profile'),
                (b'disk', b'changed', 'launch profile')):
            with self.subTest(error=error, profile=profile_bytes), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                disk = root / 'freebsd/v2.2.9/freebsd-15.1-zfs.qcow2'
                disk.parent.mkdir(parents=True)
                disk.write_bytes(disk_bytes)
                if profile_bytes is not None:
                    disk.with_suffix('.profile.json').write_bytes(profile_bytes)
                helper = root / 'vmactions/freebsd-vm/ref/anyvm.py'
                helper.parent.mkdir(parents=True)
                helper.write_bytes(b'helper')
                args = SimpleNamespace(os='FreeBSD', vm_data=root, actions_dir=root)
                with patch.dict(NATIVE.HOSTED_TARGETS['FreeBSD'], pins), \
                        patch.object(NATIVE, 'ssh') as ssh, patch.object(NATIVE, 'transfer') as transfer:
                    with self.assertRaisesRegex(NATIVE.GateError, error + ' checksum mismatch'):
                        NATIVE.execute(args)
                    ssh.assert_not_called()
                    transfer.assert_not_called()

    def test_freebsd_hosted_image_explicitly_selects_zfs(self):
        workflow = yaml.safe_load((NATIVE.ROOT / '.github/workflows/bsd-smoke.yml').read_text())
        step, = (step for step in workflow['jobs']['freebsd']['steps']
                 if step.get('uses') == './.tools/hosted-actions/vmactions/freebsd-vm/verified')
        self.assertEqual(step['with']['release'], '15.1-zfs')

    def test_freebsd_root_filesystem_evidence(self):
        for mounts, accepted in (
                (b'zroot/ROOT/default / zfs rw 0 0\ndevfs /dev devfs rw 0 0', True),
                (b'/dev/ufs/root / ufs rw 1 1\nzroot/data /data zfs rw 0 0', False),
                (b'zroot/data /data zfs rw 0 0', False),
                (b'zroot/ROOT/default / zfs', False),
                (b'zroot/ROOT/default / zfs rw 0 0\n/dev/ufs/root / ufs rw 1 1', False)):
            with self.subTest(mounts=mounts), patch.object(NATIVE, 'ssh') as ssh:
                ssh.return_value.stdout = mounts
                if accepted:
                    NATIVE.require_freebsd_zfs_root()
                else:
                    with self.assertRaises(NATIVE.GateError):
                        NATIVE.require_freebsd_zfs_root()
                ssh.assert_called_once_with('FreeBSD', '/sbin/mount -p', timeout=30)

    def test_hosted_freebsd_refuses_ufs_before_transfer_or_after_reboot(self):
        for initial_zfs in (False, True):
            with self.subTest(initial_zfs=initial_zfs), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                disk = root / 'freebsd/v2.2.9/freebsd-15.1-zfs.qcow2'
                disk.parent.mkdir(parents=True)
                disk.touch()
                disk.with_suffix('.profile.json').touch()
                helper = root / 'vmactions/freebsd-vm/ref/anyvm.py'
                helper.parent.mkdir(parents=True)
                helper.touch()
                (root / '.tools').mkdir()
                (root / '.tools/native-input.json').write_text('{"core": {}}')
                args = SimpleNamespace(os='FreeBSD', vm_data=root, actions_dir=root, conformance=None)
                mounts = [b'/dev/ufs/root / ufs rw 1 1']
                if initial_zfs:
                    mounts.insert(0, b'zroot/ROOT/default / zfs rw 0 0')
                boot_times = iter((b'before', b'after'))

                def transport(os_name, command, **kwargs):
                    if command == '/sbin/mount -p':
                        return SimpleNamespace(stdout=mounts.pop(0))
                    if command == '/sbin/sysctl -n kern.boottime':
                        return SimpleNamespace(returncode=0, stdout=next(boot_times))
                    if 'tools/bsd-native-prepare.sh' in command or command == '/sbin/shutdown -r now':
                        self.assertTrue(initial_zfs)
                        return SimpleNamespace(returncode=0)
                    self.fail('unexpected guest command: ' + command)

                with patch.object(NATIVE, 'ROOT', root), patch.object(NATIVE, 'ssh', side_effect=transport), \
                        patch.object(NATIVE, 'digest', side_effect=[NATIVE.HOSTED_TARGETS['FreeBSD'][key]
                                                                    for key in ('anyvm_sha256', 'qcow2_sha256', 'launch_profile_sha256')]), \
                        patch.object(NATIVE, 'capture', return_value='QEMU test'), \
                        patch.object(NATIVE.time, 'sleep'), patch.object(NATIVE, 'transfer') as transfer:
                    with self.assertRaisesRegex(NATIVE.GateError, 'root filesystem must be ZFS'):
                        NATIVE.execute(args)
                    self.assertEqual(transfer.call_count, int(initial_zfs))
                self.assertEqual(mounts, [])

    def test_hosted_workflow_matches_recorded_action_and_release(self):
        workflow = yaml.safe_load((NATIVE.ROOT / '.github/workflows/bsd-smoke.yml').read_text())
        for os_name, pins in NATIVE.HOSTED_TARGETS.items():
            job = workflow['jobs'][os_name.lower()]
            if os_name == 'FreeBSD':
                checkout, = (step for step in job['steps']
                             if step.get('with', {}).get('repository') == 'vmactions/freebsd-vm')
                self.assertEqual(checkout['with']['ref'], pins['action'])
                step, = (step for step in job['steps']
                         if step.get('uses') == './' + checkout['with']['path'])
                prepare, = (s for s in job['steps'] if 'verify-anyvm.patch' in s.get('run', ''))
                self.assertLess(job['steps'].index(checkout), job['steps'].index(prepare))
                self.assertLess(job['steps'].index(prepare), job['steps'].index(step))
                self.assertEqual(prepare['working-directory'], checkout['with']['path'])
                stage, = (s for s in job['steps'] if 'stage-freebsd-image' in s.get('run', ''))
                self.assertLess(job['steps'].index(stage), job['steps'].index(step))
                directory = '${{ steps.' + stage['id'] + '.outputs.directory }}'
                self.assertEqual(step['with']['data-dir'], directory)
                self.assertIs(step['with']['disable-cache'], True)
                collect, = (s for s in job['steps'] if '--os FreeBSD' in s.get('run', ''))
                self.assertEqual(collect['env']['VM_DATA'], directory)
                self.assertEqual(step['env']['AERVIUM_ANYVM_SHA256'], pins['anyvm_sha256'])
            else:
                step, = (step for step in job['steps'] if step.get('uses', '').startswith('vmactions/'))
                self.assertEqual(step['uses'].split('@')[1], pins['action'])
            self.assertEqual(step['with']['release'], pins['release'])

    def test_openbsd_hosted_release_and_helper_are_independent_of_local_image(self):
        hosted = NATIVE.HOSTED_TARGETS['OpenBSD']
        self.assertEqual((hosted['release'], hosted['builder'], hosted['anyvm_version']),
                         ('7.9', '2.1.1', '0.7.4'))
        self.assertEqual(hosted['anyvm_sha256'],
                         'a1471b3238f367e10b92a47cb42a2ee868835d94a136c0fa9a02dee415b4db03')
        local = NATIVE.LOCAL_TARGETS['OpenBSD']
        image = json.loads((NATIVE.ROOT / 'tools/local-bsd-images.json').read_text())['openbsd']
        for key in ('release', 'builder'):
            self.assertEqual(local[key], image[key])
        self.assertEqual(local['action'], '5f7b2c933b8846a138361d6843c52af4bef5d945')

    def test_hosted_openbsd_rejects_previous_helper_before_transfer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'openbsd-7.9.qcow2').touch()
            helper = root / 'vmactions/openbsd-vm/ref/anyvm.py'
            helper.parent.mkdir(parents=True)
            helper.touch()
            args = SimpleNamespace(os='OpenBSD', vm_data=root, actions_dir=root)
            previous = '40a16e846bc07030759936d792343e770acdeb14d4c9991af7409648661a650d'
            with patch.object(NATIVE, 'digest', return_value=previous) as digest, \
                    patch.object(NATIVE, 'capture', side_effect=AssertionError('accepted stale helper')), \
                    patch.object(NATIVE, 'transfer') as transfer:
                with self.assertRaisesRegex(NATIVE.GateError, 'unreviewed anyvm helper'):
                    NATIVE.execute(args)
                digest.assert_called_once_with(helper.resolve())
                transfer.assert_not_called()

    def test_local_go_budget_keeps_all_tests_and_the_reviewed_previous_wrapper(self):
        previous = Path('/private/earlier-core')
        for local, inner, outer in ((False, 600, 1800), (True, 3600, 4500)):
            with self.subTest(local=local), patch.object(NATIVE, 'capture', return_value=self.events()) as capture:
                result = NATIVE.go_tests(previous, '/reviewed/tools/go.sh', race=True, local=local)
                command, cwd = capture.call_args.args
                self.assertEqual(cwd, previous)
                self.assertEqual(command[:3], ['sh', '/reviewed/tools/go.sh', 'test'])
                self.assertIn('-timeout=' + str(inner) + 's', command)
                self.assertIn('-race', command)
                self.assertEqual(command[-1], './...')
                self.assertNotIn('-run', command)
                self.assertEqual(capture.call_args.kwargs['timeout'], outer)
                self.assertEqual(result['tests'][0]['outcome'], 'pass')

    def shard_fixture(self, root):
        sources = {'go.mod': 'module example.com/sdk\n',
                   'first/sdk_test.go': 'package first\nfunc TestAlpha(t *testing.T) {}\n'
                                        'func TestBeta(t *testing.T) {}\n'
                                        'func FuzzGamma(f *testing.F) {}\n',
                   'second/sdk_test.go': 'package second\nfunc TestAlpha(t *testing.T) {}\n'}
        for name, value in sources.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(value)
        candidate = {'sha': 'a' * 40, 'files': {name: NATIVE.digest(root / name) for name in sources}}
        parents = {('example.com/sdk/first', 'TestAlpha'), ('example.com/sdk/first', 'TestBeta'),
                   ('example.com/sdk/first', 'FuzzGamma'), ('example.com/sdk/second', 'TestAlpha')}
        return candidate, parents

    def listed_events(self, parents):
        return '\n'.join(json.dumps({'Action': 'output', 'Package': package, 'Output': name + '\n'})
                         for package, name in sorted(parents))

    def selected_events(self, parents):
        rows = []
        for package, name in sorted(parents):
            rows.extend({'Action': 'pass', 'Package': package, 'Test': test,
                         'Output': 'private response'}
                        for test in (name + '/seed#0', name))
        rows.extend({'Action': 'pass', 'Package': package} for package in sorted({p for p, _ in parents}))
        return '\n'.join(json.dumps(row) for row in rows)

    def test_local_shards_execute_every_verified_family_and_fuzz_seed_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); candidate, parents = self.shard_fixture(root)
            calls = []
            def capture(command, cwd, **kwargs):
                self.assertEqual(cwd, root)
                self.assertIn('-count=1', command)
                self.assertIn('-timeout=3600s', command)
                self.assertEqual(kwargs['timeout'], 4500)
                self.assertEqual(command[-1], './...')
                if '-list' in command:
                    return self.listed_events(parents) + '\n' + json.dumps(
                        {'Action': 'output', 'Output': 'private compiler output'})
                selector = command[command.index('-run') + 1]
                self.assertTrue(selector.startswith('^(') and selector.endswith(')$'))
                names = selector[2:-2].split('|')
                calls.extend(names)
                return self.selected_events({pair for pair in parents if pair[1] in names})
            with patch.object(NATIVE, 'capture', side_effect=capture):
                report, receipt = NATIVE.local_sdk_tests(root, candidate)
            self.assertCountEqual(calls, {name for _, name in parents})
            self.assertEqual({(row['package'], row['test']) for row in report['tests']},
                             parents | {(p, t + '/seed#0') for p, t in parents})
            self.assertNotIn('private', json.dumps((report, receipt)))
            self.assertEqual(receipt['parent_count'], 4)
            self.assertEqual(receipt['slots'], 8)
            self.assertEqual(sum(row['parent_count'] for row in receipt['shards']), 4)
            self.assertEqual(sum(row['terminal_test_count'] for row in receipt['shards']), 8)
            self.assertTrue(all(row['passed'] for row in receipt['shards']))

    def test_compiler_inventory_mismatch_or_duplicates_stop_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); candidate, parents = self.shard_fixture(root)
            valid = self.listed_events(parents)
            for listing in (self.listed_events(set(sorted(parents)[1:])),
                            self.listed_events(parents | {('example.com/sdk/first', 'TestUnexpected')}),
                            valid + '\n' + valid,
                            valid + '\n' + json.dumps({'Action': 'fail'})):
                with self.subTest(listing=listing), patch.object(NATIVE, 'capture', return_value=listing), \
                        patch.object(NATIVE, 'go_tests') as run, self.assertRaises(NATIVE.GateError):
                    NATIVE.local_sdk_tests(root, candidate)
                run.assert_not_called()

    def test_shards_reject_missing_parent_foreign_child_and_duplicate_terminal_events(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); candidate, parents = self.shard_fixture(root)
            for corruption in ('missing-parent', 'foreign-child', 'duplicate-test', 'duplicate-package',
                               'failed', 'inconsistent-package'):
                calls = []
                def capture(command, cwd, **kwargs):
                    if '-list' in command:
                        return self.listed_events(parents)
                    names = command[command.index('-run') + 1][2:-2].split('|')
                    calls.append(names)
                    selected = {pair for pair in parents if pair[1] in names}
                    rows = [json.loads(row) for row in self.selected_events(selected).splitlines()]
                    if corruption == 'missing-parent':
                        rows = [row for row in rows if '/' in row.get('Test', '/')]
                    elif corruption == 'foreign-child':
                        rows.append({'Action': 'pass', 'Package': 'example.com/sdk/first',
                                     'Test': 'TestUnexpected/seed#0'})
                    elif corruption == 'duplicate-test':
                        rows.append(rows[0])
                    elif corruption == 'duplicate-package':
                        rows.append(rows[-1])
                    elif corruption == 'failed':
                        rows[0]['Action'] = 'fail'
                    elif len(calls) == 2:
                        for row in rows:
                            if 'Test' not in row and row['Package'] == 'example.com/sdk/first':
                                row['Action'] = 'skip'
                    return '\n'.join(json.dumps(row) for row in rows)
                with self.subTest(corruption=corruption), patch.object(NATIVE, 'capture', side_effect=capture), \
                        self.assertRaises(NATIVE.GateError):
                    NATIVE.local_sdk_tests(root, candidate)
                self.assertEqual(len(calls), 2 if corruption == 'inconsistent-package' else 1)

    def test_inventory_rejects_changed_sources_unverified_module_and_build_constraints(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); candidate, parents = self.shard_fixture(root)
            self.assertEqual(NATIVE.declared_tests(root, candidate), parents)
            changed = root / 'first/sdk_test.go'
            changed.write_text('//go:build openbsd\n' + changed.read_text())
            with self.assertRaises(NATIVE.GateError):
                NATIVE.declared_tests(root, candidate)
            candidate['files']['first/sdk_test.go'] = NATIVE.digest(changed)
            with self.assertRaises(NATIVE.GateError):
                NATIVE.declared_tests(root, candidate)
            del candidate['files']['go.mod']
            with self.assertRaises(NATIVE.GateError):
                NATIVE.declared_tests(root, candidate)

    def test_selector_rejects_regex_injection_duplicate_or_secret_names(self):
        for parents in ([], ['TestAlpha', 'TestAlpha'], ['TestBeta', 'TestAlpha'],
                        ['TestAlpha|.*'], ['TestAlpha/subtest'], ['Testghp_' + 'x' * 32]):
            with self.subTest(parents=parents), patch.object(NATIVE, 'capture') as capture, \
                    self.assertRaises(NATIVE.GateError):
                NATIVE.go_tests(parents=parents)
            capture.assert_not_called()

    def test_failed_commands_preserve_only_safe_diagnostics_and_still_fail(self):
        secret = 'AK' + 'IA' + 'A' * 16
        events = self.events('fail') + '\n' + json.dumps({'Action': [], 'Output': secret})
        raw = events.encode() + b'\npanic: test timed out after 10m0s\n'
        for timeout in (False, True):
            with self.subTest(timeout=timeout), tempfile.TemporaryDirectory() as directory:
                failure = (subprocess.TimeoutExpired('private command', 1800, output=raw, stderr=secret.encode())
                           if timeout else None)
                result = SimpleNamespace(returncode=2, stdout=raw, stderr=secret.encode())
                with patch.object(NATIVE, 'ROOT', Path(directory)), patch.object(
                        NATIVE.subprocess, 'run', return_value=result, side_effect=failure):
                    with self.assertRaises(subprocess.TimeoutExpired if timeout else NATIVE.GateError):
                        NATIVE.capture(['sh', 'tools/go.sh', 'test', './...'])
                path = Path(directory) / '.tools/native-private/command-failure.json'
                text = path.read_text()
                self.assertNotIn(secret, text)
                self.assertNotIn('private', text)
                self.assertNotIn('Output', text)
                safe = NATIVE.command_failure_summary(json.loads(text))
                self.assertEqual(safe['command_kind'], 'go-test')
                self.assertTrue(safe['go_package_deadline_exceeded'])
                self.assertEqual(safe['command_deadline_exceeded'], timeout)
                self.assertEqual(safe['terminal_tests']['fail'], 1)
                self.assertEqual(safe['failed_top_level_tests'], ['FuzzExample'])
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                for change in ({'Output': secret}, {'failed_top_level_tests': ['Test' + secret]},
                               {'exit_code': 0}, {'terminal_tests': {'pass': True, 'skip': 0, 'fail': 0}}):
                    with self.assertRaises(NATIVE.GateError):
                        NATIVE.command_failure_summary({**safe, **change})

    def test_expanded_terminal_test_inventory_fits_bounded_report(self):
        tests = [{'package': 'aervium/internal/probe',
                  'test': 'TestExpandedSDK/field-%06d' % number, 'outcome': 'pass'}
                 for number in range(50000)]
        payload = json.dumps({'tests': tests}).encode()
        self.assertGreater(len(payload), 4 << 20)
        self.assertLess(len(payload), NATIVE.NATIVE_REPORT_MAX_BYTES)
        report = NATIVE.decode_native_report(payload)
        self.assertEqual(report['tests'], tests)

    def test_report_size_boundary_and_malformed_objects_fail_closed(self):
        payload = b'{"passed":true}'
        at_limit = payload + b' ' * (NATIVE.NATIVE_REPORT_MAX_BYTES - len(payload))
        self.assertEqual(NATIVE.decode_native_report(at_limit), {'passed': True})
        with patch.object(NATIVE.json, 'loads') as loads, self.assertRaises(NATIVE.GateError):
            NATIVE.decode_native_report(at_limit + b' ')
        loads.assert_not_called()
        for malformed in (b'[]', b'null', b'"report"', b'{'):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                NATIVE.decode_native_report(malformed)

    def events(self, outcome='pass'):
        return '\n'.join(json.dumps(event) for event in (
            {'Action': 'output', 'Output': 'private captured response must disappear'},
            {'Action': outcome, 'Package': 'aervium/internal/test', 'Test': 'FuzzExample/seed#0',
             'Output': 'private assertion must disappear'},
            {'Action': outcome, 'Package': 'aervium/internal/test'},
        ))

    def test_output_is_dropped_even_when_attached_to_terminal_events(self):
        report = NATIVE.test_summary(self.events())
        self.assertNotIn('private', json.dumps(report))
        self.assertEqual(report['tests'][0]['test'], 'FuzzExample/seed#0')

    def test_failed_or_empty_execution_cannot_be_reported_as_passing(self):
        for events in (self.events('fail'), '', json.dumps({'Action': 'output', 'Output': 'ok'})):
            with self.assertRaises(ValueError):
                NATIVE.test_summary(events)

    def test_credential_like_labels_are_rejected(self):
        for value in ('AK' + 'IA' + 'A' * 16, 'Authorization: Bearer test', 'ghp_' + 'x' * 32):
            with self.assertRaises(ValueError):
                NATIVE.label(value)

    def test_native_package_epoch_and_cache_hash_names_are_allowed(self):
        for name in ('git-2.51.0_1,1~' + 'b' * 64 + '.pkg', 'package(abi)-1.0.pkg',
                     'a' * 250 + '.pkg'):
            self.assertEqual(unquote(NATIVE.archive_name(name)), name)
        with self.assertRaises(ValueError):
            NATIVE.archive_name('AK' + 'IA' + 'A' * 16 + '.pkg')

    def test_modified_and_escaping_sources_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'test.go'
            source.write_text('package test\n')
            candidate = {'sha': 'a' * 40, 'files': {'test.go': NATIVE.digest(source)}}
            NATIVE.verify_snapshot(root, candidate)
            source.write_text('package changed\n')
            with self.assertRaises(ValueError):
                NATIVE.verify_snapshot(root, candidate)
            candidate['files'] = {'../test.go': 'b' * 64}
            with self.assertRaises(ValueError):
                NATIVE.verify_snapshot(root, candidate)

    def test_native_sdk_label_follows_selected_conformance_requirements(self):
        root = 'github.com/aws/aws-sdk-go-v2'
        modules = [{'Path': root + '/service/iam', 'Version': 'v1.64.4'},
                   {'Path': root + '/credentials', 'Version': 'v1.20.9'},
                   {'Path': root + '/service/sts', 'Version': 'v1.51.4'},
                   {'Path': root, 'Version': 'v1.47.3'}]
        self.assertEqual(NATIVE.sdk_pins(modules), SDK_LABEL)
        for changed in (modules[:-1], modules + modules[:1],
                        [dict(modules[0], Version='v1.2.3-private'), *modules[1:]],
                        [dict(modules[0], Indirect=True), *modules[1:]]):
            with self.assertRaises(NATIVE.GateError):
                NATIVE.sdk_pins(changed)
        modules[-1]['Version'] = 'v1.99.0'
        self.assertEqual(NATIVE.sdk_pins(modules), 'root v1.99.0 / IAM v1.64.4 / STS v1.51.4')

    def test_sdk_report_requires_full_success_and_drops_response_fields(self):
        report = {'passed': True, 'sdk': SDK_LABEL, 'endpoint': 'private',
                  'cases': [{'id': 'M1-AUDIT-001', 'name': 'audit', 'passed': True,
                             'response': 'private'} for _ in range(180)]}
        self.assertNotIn('private', json.dumps(NATIVE.sdk_summary(report, SDK_LABEL)))
        for bad in ('root v1.47.1 / IAM v1.64.1 / STS v1.51.1', None, 'private'):
            with self.assertRaises(NATIVE.GateError):
                NATIVE.sdk_summary({**report, 'sdk': bad}, SDK_LABEL)
        report['cases'][0]['passed'] = False
        with self.assertRaises(ValueError):
            NATIVE.sdk_summary(report, SDK_LABEL)
        report['cases'].pop(0)
        with self.assertRaises(ValueError):
            NATIVE.sdk_summary(report, SDK_LABEL)

    def test_source_transfer_excludes_git_credentials_caches_and_fixtures(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'main.go').write_text('package main\n')
            (root / '.git').mkdir()
            (root / '.git/credentials').write_text('private checkout credential')
            (root / 'credentials.json').write_text('private bootstrap fixture')
            candidate = {'sha': 'a' * 40, 'files': {'main.go': NATIVE.digest(root / 'main.go')}}
            data = NATIVE.source_archive(root, candidate, {'core': candidate, 'conformance': None})
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                self.assertEqual(archive.getnames(), ['main.go', '.tools/native-input.json'])
            self.assertNotIn(b'private', data)

    def test_reset_report_rejects_skipped_duplicate_and_incomplete_evidence(self):
        names = {'operator-root-cleanup', 'graceful-graceful-fixture-removal'}
        for mode in ('graceful', 'killed'):
            names.update(mode + '-' + name for name in (
                'bootstrap-positive-control', 'user-key-positive-control', 'session-positive-control',
                'restart-same-authorities', 'unchanged-endpoints', 'fresh-bootstrap-and-ca',
                'new-bootstrap-positive-control', 'old-bootstrap-modeled-rejection',
                'old-user-key-modeled-rejection', 'old-session-modeled-rejection',
                'only-fresh-bootstrap-user', 'only-fresh-bootstrap-key', 'only-fresh-bootstrap-policy',
                'no-previous-roles', 'previous-marker-rejected', 'replacement-stop',
                'replacement-fixture-removal'))
        names.update('setup-case-' + str(i) for i in range(60 - len(names)))
        report = {'passed': True, 'sdk': SDK_LABEL,
                  'private': 'discard-me', 'cases': [
                      {'id': 'M1-RESET-001', 'name': name, 'passed': True, 'response': 'discard-me'}
                      for name in sorted(names)]}
        self.assertNotIn('discard-me', json.dumps(NATIVE.reset_summary(report, SDK_LABEL)))
        for changed in (
                {**report, 'sdk': 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1'},
                {**report, 'passed': False},
                {**report, 'cases': report['cases'][:-1]},
                {**report, 'cases': [report['cases'][0]] * 60},
                {**report, 'cases': [{**case, 'id': 'OTHER-001'} for case in report['cases']]},
                {**report, 'cases': [{**case, 'passed': False} for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'setup-' + str(i)}
                                     for i, case in enumerate(report['cases'])]},
        ):
            with self.assertRaises(ValueError):
                NATIVE.reset_summary(changed, SDK_LABEL)

    def test_isolation_report_requires_both_accounts_directions_controls_and_cleanup(self):
        names = {'operator-root-cleanup'}
        for mode in ('different-account', 'same-account'):
            names.update(mode + '-' + name for name in (
                'independent-fixtures', 'distinct-immutable-identities',
                'configured-account-and-arn-relationship', 'concurrent-revocation-isolation',
                'a-old-trust-does-not-rebind', 'b-original-trust-unaffected',
                'a-deleted-role-session-rejected', 'b-original-session-unaffected',
                'a-recreated-user-new-id', 'a-recreated-role-new-id',
                'a-recreated-role-positive-control'))
            for side in ('a', 'b'):
                names.update(mode + '-' + side + '-' + name for name in (
                    'bootstrap-positive-control', 'user-positive-control', 'session-positive-control',
                    'foreign-bootstrap-rejected', 'foreign-user-key-rejected', 'foreign-session-rejected',
                    'foreign-secret-rejected', 'foreign-token-rejected', 'foreign-key-update-rejected',
                    'foreign-key-delete-rejected', 'foreign-user-marker-rejected',
                    'foreign-role-marker-rejected', 'own-user-marker-positive-control',
                    'own-role-marker-positive-control', 'foreign-account-id-rejected',
                    'role-arn-account-binding', 'trust-principal-account-binding',
                    'own-trust-positive-control', 'unknown-policy-key-rejected', 'policy-preserved',
                    'own-user-policy-positive-control', 'own-policy-does-not-expand',
                    'public-state-unchanged', 'stop', 'fixture-removal'))
        names.update('setup-case-' + str(i) for i in range(181 - len(names)))
        report = {'passed': True, 'sdk': SDK_LABEL,
                  'credentials': 'discard-me', 'cases': [
                      {'id': 'IAM-ISOLATION-001', 'name': name, 'passed': True, 'response': 'discard-me'}
                      for name in sorted(names)]}
        self.assertNotIn('discard-me', json.dumps(NATIVE.isolation_summary(report, SDK_LABEL)))
        for changed in (
                {**report, 'sdk': 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1'},
                {**report, 'passed': False},
                {**report, 'cases': report['cases'][:-1]},
                {**report, 'cases': [report['cases'][0]] * 181},
                {**report, 'cases': [{**case, 'id': 'OTHER-001'} for case in report['cases']]},
                {**report, 'cases': [{**case, 'passed': False} for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'setup-' + str(i)}
                                     for i, case in enumerate(report['cases'])]},
                {**report, 'cases': [{**case, 'name': 'replacement-control'}
                                     if case['name'] == 'same-account-b-foreign-token-rejected' else case
                                     for case in report['cases']]},
        ):
            with self.assertRaises(ValueError):
                NATIVE.isolation_summary(changed, SDK_LABEL)

    def test_recovery_report_rejects_missing_fault_boundaries_and_secret_checks(self):
        names = {'bootstrap-positive-control', 'user-policy-positive-control',
                 'role-policy-positive-control', 'public-object-cleanup',
                 'process-stop', 'fixture-removal', 'operator-root-cleanup'}
        for action in ('CreateUser', 'CreateRole', 'CreateAccessKey', 'PutUserPolicy',
                       'PutRolePolicy', 'UpdateAssumeRolePolicy', 'DeleteUser', 'DeleteRole'):
            names.update('precommit-' + action + '-' + suffix for suffix in (
                'truncated-wire-rejected', 'public-state-preserved'))
            names.add('postcommit-' + action + '-withheld-once')
            if action != 'CreateAccessKey':
                names.add('postcommit-' + action + '-reconciled')
        for action in ('PutUserPolicy', 'PutRolePolicy', 'UpdateAssumeRolePolicy'):
            names.update('postcommit-' + action + '-' + suffix for suffix in (
                'deny-observed', 'restored', 'positive-control'))
        names.update(('postcommit-CreateUser-retry-is-duplicate',
                      'postcommit-CreateRole-retry-is-duplicate',
                      'postcommit-DeleteUser-recreate-new-id',
                      'postcommit-DeleteRole-recreate-new-id',
                      'lost-key-identified-by-metadata', 'lost-key-commit-positive-control',
                      'lost-key-secret-not-redisclosed', 'retry-create-allocates-distinct-key',
                      'lost-and-retry-consume-two-slots', 'lost-key-counts-toward-quota',
                      'orphan-key-deleted', 'retry-key-deleted', 'orphan-key-now-rejected',
                      'retry-key-now-rejected', 'fresh-key-rotation',
                      'fresh-key-does-not-reuse-secret', 'fresh-key-positive-control',
                      'fresh-key-list-still-no-secret'))
        names.update('setup-' + str(i) for i in range(77 - len(names)))
        report = {'passed': True, 'sdk': SDK_LABEL,
                  'response': 'discard-me', 'cases': [
                      {'id': 'IAM-ATOMIC-001', 'name': name, 'passed': True, 'secret': 'discard-me'}
                      for name in sorted(names)]}
        self.assertNotIn('discard-me', json.dumps(NATIVE.recovery_summary(report, SDK_LABEL)))
        for changed in (
                {**report, 'sdk': 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1'},
                {**report, 'passed': False},
                {**report, 'cases': report['cases'][:-1]},
                {**report, 'cases': [report['cases'][0]] * 77},
                {**report, 'cases': [{**case, 'id': 'OTHER-001'} for case in report['cases']]},
                {**report, 'cases': [{**case, 'passed': False} for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'missing-control'}
                                     if case['name'] == 'lost-key-secret-not-redisclosed' else case
                                     for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'missing-control'}
                                     if case['name'] == 'precommit-CreateAccessKey-truncated-wire-rejected'
                                     else case for case in report['cases']]},
        ):
            with self.assertRaises(ValueError):
                NATIVE.recovery_summary(changed, SDK_LABEL)


    def test_startup_report_requires_exact_faults_permission_controls_and_cleanup(self):
        names = {'unprivileged-operator', 'operator-root-cleanup'}
        for scenario in ('account-short', 'account-nondigit', 'iam-hostname',
                         'sts-hostname', 'iam-missing-port', 'sts-invalid-port',
                         'unknown-flag', 'positional-argument', 'temp-missing',
                         'temp-file', 'temp-no-write', 'temp-no-search'):
            names.update(scenario + '-' + check for check in (
                'input-prepared', 'process-started', 'bounded-modeled-exit',
                'no-readiness-output', 'no-residual-fixture', 'iam-port-refused',
                'sts-port-refused', 'same-ports-positive-start', 'positive-bootstrap-sdk',
                'positive-fixture-protected', 'positive-stop', 'positive-fixture-removal',
                'positive-iam-port-refused', 'positive-sts-port-refused'))
        report = {'passed': True, 'sdk': SDK_LABEL,
                  'private': 'discard-me', 'cases': [
                      {'id': 'M1-RESET-001', 'name': name, 'passed': True, 'response': 'discard-me'}
                      for name in sorted(names)]}
        self.assertNotIn('discard-me', json.dumps(NATIVE.startup_summary(report, SDK_LABEL)))
        for changed in (
                {**report, 'sdk': 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1'},
                {**report, 'passed': False},
                {**report, 'cases': report['cases'][:-1]},
                {**report, 'cases': [report['cases'][0]] * 170},
                {**report, 'cases': [{**case, 'id': 'OTHER-001'} for case in report['cases']]},
                {**report, 'cases': [{**case, 'passed': False} for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'missing-control'}
                                     if case['name'] == 'temp-no-write-input-prepared' else case
                                     for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'missing-control'}
                                     if case['name'] == 'sts-invalid-port-iam-port-refused' else case
                                     for case in report['cases']]},
        ):
            with self.assertRaises(ValueError):
                NATIVE.startup_summary(changed, SDK_LABEL)

    def test_startup_worker_drops_root_groups_and_ambient_environment(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            core, companion = root / 'core', root / 'companion'
            for directory, executable in ((core, 'aervium-dev'), (companion, 'startup-probe')):
                (directory / 'bin').mkdir(parents=True)
                (directory / 'bin' / executable).write_bytes(b'verified nonsecret executable')
            calls = []
            def run(command, **kwargs):
                calls.append(kwargs)
                self.assertEqual(kwargs['user'], 65534)
                self.assertEqual(kwargs['group'], 65534)
                self.assertEqual(kwargs['extra_groups'], [])
                self.assertEqual(kwargs['env'], {'TMPDIR': str(kwargs['cwd'])})
                self.assertEqual(kwargs['cwd'].stat().st_mode & 0o777, 0o700)
                for executable in (command[0], command[2]):
                    self.assertEqual(Path(executable).stat().st_mode & 0o777, 0o555)
                    self.assertEqual(Path(executable).read_bytes(), b'verified nonsecret executable')
                self.assertEqual({p.name for p in kwargs['cwd'].parent.iterdir()},
                                 {'worker', 'aervium-dev', 'startup-probe'})
                return SimpleNamespace(returncode=0, stdout=b'{}')
            with patch.object(NATIVE, 'ROOT', core), patch.object(NATIVE.os, 'geteuid', return_value=0), \
                    patch.object(NATIVE.os, 'chown'), \
                    patch.object(NATIVE.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=65534, pw_gid=65534)), \
                    patch.object(NATIVE.subprocess, 'run', side_effect=run):
                self.assertEqual(NATIVE.startup_capture(companion), '{}')
                self.assertEqual(len(calls), 1)
            with patch.object(NATIVE.os, 'geteuid', return_value=0), \
                    patch.object(NATIVE.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=0, pw_gid=0)):
                with self.assertRaises(ValueError):
                    NATIVE.startup_capture(companion)


    def test_upgrade_report_requires_both_directions_signals_controls_and_cleanup(self):
        names = {'distinct-reviewed-binaries', 'operator-root-cleanup'}
        for direction in ('upgrade', 'rollback'):
            for mode in ('graceful', 'killed'):
                prefix = direction + '-' + mode + '-'
                names.update(prefix + name for name in (
                    'initial-start', 'bootstrap-positive-control', 'seed-user', 'seed-user-key',
                    'seed-user-policy', 'seed-bootstrap-extra-policy', 'seed-role', 'seed-role-policy',
                    'user-key-positive-control', 'seed-session', 'session-positive-control', 'seed-marker',
                    'process-stop', 'restart-same-authorities', 'unchanged-endpoints',
                    'fresh-bootstrap-and-ca', 'new-bootstrap-positive-control',
                    'old-bootstrap-modeled-rejection', 'old-user-key-modeled-rejection',
                    'old-session-modeled-rejection', 'only-fresh-bootstrap-user',
                    'only-fresh-bootstrap-key', 'no-previous-roles', 'only-fresh-bootstrap-policy',
                    'previous-user-missing', 'previous-role-missing', 'previous-marker-rejected',
                    'replacement-stop', 'replacement-fixture-removal'))
                if mode == 'graceful':
                    names.add(prefix + 'graceful-fixture-removal')
        report = {'passed': True, 'sdk': SDK_LABEL,
                  'private': 'discard-me', 'cases': [
                      {'id': 'M1-RESET-001', 'name': name, 'passed': True, 'response': 'discard-me'}
                      for name in sorted(names)]}
        self.assertEqual(len(names), 120)
        self.assertNotIn('discard-me', json.dumps(NATIVE.upgrade_summary(report, SDK_LABEL)))
        for changed in (
                {**report, 'sdk': 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1'},
                {**report, 'passed': False},
                {**report, 'cases': report['cases'][:-1]},
                {**report, 'cases': [report['cases'][0]] * 120},
                {**report, 'cases': [{**case, 'id': 'OTHER-001'} for case in report['cases']]},
                {**report, 'cases': [{**case, 'passed': False} for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'missing-control'}
                                     if case['name'] == 'rollback-killed-old-session-modeled-rejection' else case
                                     for case in report['cases']]},
                {**report, 'cases': [{**case, 'name': 'missing-control'}
                                     if case['name'] == 'upgrade-graceful-graceful-fixture-removal' else case
                                     for case in report['cases']]},
        ):
            with self.assertRaises(ValueError):
                NATIVE.upgrade_summary(changed, SDK_LABEL)

    def test_revision_pair_rejects_equal_docs_only_and_unreviewed_modules(self):
        files = {name: 'c' * 64 for name in ('.go-version', 'go.mod', 'tools/go-artifacts.json',
                                            'internal/server.go', 'README.md')}
        current = {'sha': 'a' * 40, 'files': files}
        previous = {'sha': 'b' * 40, 'files': {**files, 'internal/server.go': 'd' * 64}}
        NATIVE.verify_revision_pair(current, previous)
        for changed in (
                {**previous, 'sha': current['sha']},
                {**previous, 'sha': 'main'},
                {**previous, 'files': {**files, 'README.md': 'd' * 64}},
                {**previous, 'files': {**files, 'internal/server_test.go': 'd' * 64}},
                {**previous, 'files': {**previous['files'], 'go.mod': 'e' * 64}},
                {**previous, 'files': {**previous['files'], 'go.sum': 'e' * 64}},
                {**previous, 'files': {**previous['files'], '.go-version': 'e' * 64}},
                {**previous, 'files': {**previous['files'], 'tools/go-artifacts.json': 'e' * 64}},
                {**previous, 'files': {k:v for k,v in previous['files'].items() if k != 'go.mod'}},
        ):
            with self.assertRaises(ValueError):
                NATIVE.verify_revision_pair(current, changed)


if __name__ == '__main__':
    unittest.main()

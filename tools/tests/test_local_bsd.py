# SPDX-License-Identifier: BSD-3-Clause
"""Local emulation must retain isolated transport, verified images and teardown."""
import importlib.util
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('local_bsd', Path(__file__).resolve().parents[1] / 'local-bsd.py')
LOCAL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LOCAL)


class LocalBSDTests(unittest.TestCase):
    def test_boot_check_requires_zfs_only_on_freebsd(self):
        for osname, mounts, accepted in (
                ('FreeBSD', b'/dev/ufs/root / ufs rw 1 1\n', False),
                ('FreeBSD', b'zroot/ROOT/default / zfs rw 0 0\n', True),
                ('OpenBSD', None, True)):
            with self.subTest(os=osname, mounts=mounts), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                process = Mock()
                process.poll.return_value = None
                checks = []

                def command(argv, **kwargs):
                    if argv[0] == 'ssh-keygen':
                        Path(argv[argv.index('-f') + 1] + '.pub').write_bytes(b'fixture')
                    else:
                        self.assertEqual(argv[0], 'ssh')
                        self.assertEqual(argv[-2:], ['freebsd', '/sbin/mount -p'])
                        config = Path(argv[argv.index('-F') + 1])
                        self.assertIn('checkpoint.key', config.read_text())
                        checks.append(argv[-1])
                        return SimpleNamespace(returncode=0, stdout=mounts)

                with patch.object(LOCAL, 'fetch', return_value=(root, root / 'disk')), \
                        patch.object(LOCAL.socket, 'socket') as sock, \
                        patch.object(LOCAL.subprocess, 'Popen', return_value=process), \
                        patch.object(LOCAL.subprocess, 'run', side_effect=command), \
                        patch.object(LOCAL, 'connection', return_value=SimpleNamespace(
                            returncode=0, stdout=(osname + '\namd64\n').encode())), \
                        patch.object(LOCAL, 'verify_image') as verify, patch('builtins.print') as report:
                    sock.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 22123)
                    args = SimpleNamespace(mode='boot-check', os=osname)
                    if accepted:
                        LOCAL.run(args)
                        report.assert_called_once()
                    else:
                        with self.assertRaisesRegex(ValueError, 'root filesystem must be ZFS'):
                            LOCAL.run(args)
                        report.assert_not_called()
                    self.assertEqual(checks, ['/sbin/mount -p'] if osname == 'FreeBSD' else [])
                    process.terminate.assert_called_once()
                    verify.assert_called_once_with(root, osname)

    def test_openbsd_workspace_maps_all_candidates_to_persistent_private_storage(self):
        args = SimpleNamespace(conformance=Path('/project/source/conformance'),
                               previous_core=Path('/project/source/core/.tools/previous'))
        response = SimpleNamespace(returncode=0, stdout=b'100000000 90000000\n')
        with patch.object(LOCAL, 'ROOT', Path('/project/source/core')), \
                patch.object(LOCAL, 'connection', return_value=response) as connection:
            result = LOCAL.prepare_openbsd_workspace(Path('/private/config'), args)
        self.assertEqual(result['kind'], 'private-persistent-home-filesystem')
        self.assertEqual(result['available_bytes_before_transfer'], 90000000 * 1024)
        self.assertEqual(result['minimum_available_bytes'], 4 << 30)
        command = connection.call_args.args[2]
        self.assertIn('/project/source', command)
        self.assertIn('/home/aervium-native-workspace', command)
        self.assertIn('install -d -m 700', command)
        self.assertIn('test ! -L', command)
        self.assertNotIn('rm ', command)
        self.assertEqual(connection.call_args.args[:2], (Path('/private/config'), 'OpenBSD'))

    def test_openbsd_workspace_rejects_errors_malformed_and_small_capacity(self):
        args = SimpleNamespace(conformance=None, previous_core=None)
        for response in (SimpleNamespace(returncode=1, stdout=b'100000000 90000000\n'),
                         SimpleNamespace(returncode=0, stdout=b'private log output'),
                         SimpleNamespace(returncode=0, stdout=b'100000000 1000\n'),
                         SimpleNamespace(returncode=0, stdout=b'1000 90000000\n')):
            with self.subTest(response=response), patch.object(LOCAL, 'ROOT', Path('/project/source/core')), \
                    patch.object(LOCAL, 'connection', return_value=response), self.assertRaises(ValueError):
                LOCAL.prepare_openbsd_workspace(Path('/private/config'), args)

    def test_openbsd_workspace_rejects_broad_or_recursive_prefix_before_guest_calls(self):
        for root, companion in ((Path('/core'), Path('/other')),
                                (Path('/tmp/source/core'), Path('/tmp/source/conformance')),
                                (Path('/home/aervium-native-workspace/core'), Path('/home/aervium-native-workspace/other'))):
            args = SimpleNamespace(conformance=companion, previous_core=None)
            with patch.object(LOCAL, 'ROOT', root), patch.object(LOCAL, 'connection') as connection, \
                    patch.object(Path, 'resolve', autospec=True, side_effect=lambda path: path), \
                    self.assertRaises(ValueError):
                LOCAL.prepare_openbsd_workspace(Path('/private/config'), args)
            connection.assert_not_called()

    def test_openbsd_workspace_quotes_source_paths_as_literal_arguments(self):
        prefix = Path("/project/a b$(private)'source")
        args = SimpleNamespace(conformance=prefix / 'conformance', previous_core=None)
        response = SimpleNamespace(returncode=0, stdout=b'100000000 90000000\n')
        with patch.object(LOCAL, 'ROOT', prefix / 'core'), \
                patch.object(LOCAL, 'connection', return_value=response) as connection:
            LOCAL.prepare_openbsd_workspace(Path('/private/config'), args)
        script = shlex.split(connection.call_args.args[2])[2]
        link = next(line for line in script.splitlines() if line.startswith('ln -s '))
        self.assertEqual(shlex.split(link), ['ln', '-s', '/home/aervium-native-workspace', str(prefix)])

    def test_qemu_uses_snapshot_tcg_and_only_loopback_ssh_without_host_mounts(self):
        command = LOCAL.qemu_command(Path('/private/image.qcow2'), 22123, Path('/private/run'))
        self.assertIn('-snapshot', command)
        self.assertIn('pc,accel=tcg,hpet=off,smm=off', command)
        self.assertIn('none', command)
        network = command[command.index('-netdev') + 1]
        self.assertIn('hostfwd=tcp:127.0.0.1:22123-', network)
        self.assertIn('dns=192.168.122.3,', network)
        for value in command:
            self.assertNotIn('virtfs', value)
            self.assertNotIn('fsdev', value)
            self.assertNotIn('0.0.0.0', value)

    def test_qemu_resources_match_the_local_evidence_profile(self):
        profile = LOCAL.native_module().LOCAL_VM_PROFILE
        self.assertEqual(profile, {'cpu': 4, 'memory_mib': 4096})
        command = LOCAL.qemu_command(Path('/private/image.qcow2'), 22123, Path('/private/run'))
        self.assertEqual(command[command.index('-smp') + 1], str(profile['cpu']))
        self.assertEqual(command[command.index('-m') + 1], str(profile['memory_mib']))

    def test_image_tampering_and_symlinks_fail_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            asset = directory / 'image.qcow2.zst'
            asset.write_bytes(b'changed')
            pins = {'freebsd': {'assets': {asset.name: {'sha256': '0' * 64}}}}
            with patch.object(LOCAL, 'PINS', pins), self.assertRaises(ValueError):
                LOCAL.verify_image(directory, 'FreeBSD')
            asset.unlink()
            asset.symlink_to(directory / 'elsewhere')
            with patch.object(LOCAL, 'PINS', pins), self.assertRaises(ValueError):
                LOCAL.verify_image(directory, 'FreeBSD')

    def test_qemu_is_killed_and_reaped_if_normal_teardown_times_out(self):
        process = Mock()
        process.poll.return_value = None
        process.wait.side_effect = [subprocess.TimeoutExpired('qemu', 15), 0]
        LOCAL.stop(process)
        process.terminate.assert_called_once()
        process.kill.assert_called_once()
        self.assertEqual(process.wait.call_count, 2)

    def test_private_ssh_config_cannot_use_the_developer_agent_or_known_hosts(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            path = work / 'config'
            LOCAL.ssh_config(path, 'FreeBSD', 22123, work / 'private.key', work)
            config = path.read_text()
            self.assertIn('HostName 127.0.0.1', config)
            self.assertIn('IdentityAgent none', config)
            self.assertIn('IdentitiesOnly yes', config)
            self.assertIn(str(work / 'known_hosts'), config)
            self.assertNotIn('~/.ssh', config)

    def test_failed_download_removes_stale_passing_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = root / '.tools/native-report/freebsd.json'
            report.parent.mkdir(parents=True)
            report.write_text('{"passed":true}')
            failure = root / '.tools/native-failures/freebsd.json'
            failure.parent.mkdir()
            failure.write_text('{"passed":false}')
            with patch.object(LOCAL, 'ROOT', root), patch.object(LOCAL, 'fetch', side_effect=ValueError('download')):
                with self.assertRaises(ValueError):
                    LOCAL.run(SimpleNamespace(os='FreeBSD', mode='run'))
            self.assertFalse(report.exists())
            self.assertFalse(failure.exists())

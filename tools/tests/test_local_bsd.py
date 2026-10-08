# SPDX-License-Identifier: BSD-3-Clause
"""Local emulation must retain isolated transport, verified images and teardown."""
import importlib.util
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

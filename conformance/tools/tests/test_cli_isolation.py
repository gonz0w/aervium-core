# SPDX-License-Identifier: BSD-3-Clause
"""Adversarial command-boundary and VM configuration regressions."""
import importlib.util
import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

TOOLS = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, TOOLS / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


guest = module('cli_guest', 'cli-guest.py')
vm = module('cli_vm', 'cli-vm.py')


class CommandBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.home = Path(self.directory.name)
        self.env = guest.environment(self.home, 'synthetic-key', 'synthetic-secret')

    def tearDown(self):
        self.directory.cleanup()

    def run_child(self, code, **kwargs):
        return guest.bounded([sys.executable, '-c', code], self.env, self.home, **kwargs)

    def test_combined_output_cap_and_nonzero_result(self):
        rc, out, err = self.run_child("import os;os.write(1,b'ok');os.write(2,b'failure');raise SystemExit(7)")
        self.assertEqual((rc, out, err), (7, b'ok', b'failure'))
        with self.assertRaises(ValueError):
            self.run_child("import os;os.write(1,b'x'*600);os.write(2,b'x'*600)", cap=1024)

    def test_deadline_kills_busy_process_without_socket_timeout(self):
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.run_child('import signal; signal.alarm(2)\nwhile True: pass', timeout=.15)
        self.assertLess(time.monotonic() - started, 3)

    def test_descendant_cannot_hold_pipes_past_parent_exit(self):
        pid_file = self.home / 'pid'
        code = "import subprocess,pathlib; p=subprocess.Popen([" + repr(sys.executable) + ",'-c','import time;time.sleep(30)']);pathlib.Path('pid').write_text(str(p.pid))"
        with self.assertRaises(TimeoutError):
            self.run_child(code, timeout=.5)
        self.assertTrue(pid_file.exists())
        pid = int(pid_file.read_text())
        # kill(0) also reports zombies as alive; accept only exited/zombie descendants.
        if sys.platform == 'darwin':
            result = subprocess.run(['ps', '-o', 'stat=', '-p', str(pid)], capture_output=True)
            self.assertTrue(result.returncode or not result.stdout.strip() or result.stdout.strip().startswith(b'Z'))
        else:
            stat = Path('/proc') / str(pid) / 'stat'
            self.assertTrue(not stat.exists() or stat.read_text().split()[2] == 'Z')

    def test_invalid_limits_do_not_start_a_process(self):
        with patch.object(guest.subprocess, 'Popen') as popen:
            for kwargs in ({'timeout': 0}, {'timeout': 61}, {'cap': 0}, {'cap': guest.CAP + 1}, {'data': b'x' * 65537},
                           {'data': 'not-bytes'}):
                with self.assertRaises(ValueError):
                    guest.bounded(['unreachable'], self.env, self.home, **kwargs)
            popen.assert_not_called()

    def test_poisoned_ambient_environment_is_not_inherited(self):
        poison = {'AWS_PROFILE': 'host-profile', 'AWS_ACCESS_KEY_ID': 'host-key',
                  'AWS_SHARED_CREDENTIALS_FILE': '/host/credentials',
                  'HTTP_PROXY': 'http://proxy', 'https_proxy': 'http://proxy',
                  'AWS_WEB_IDENTITY_TOKEN_FILE': '/host/token', 'AWS_DATA_PATH': '/host/models',
                  'AWS_CONTAINER_CREDENTIALS_FULL_URI': 'http://metadata', 'PYTHONPATH': '/host/plugins'}
        with patch.dict(os.environ, poison):
            rc, out, _ = self.run_child('import os,json;print(json.dumps(dict(os.environ)))')
        actual = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertEqual(actual['AWS_ACCESS_KEY_ID'], 'synthetic-key')
        self.assertEqual(actual['AWS_SHARED_CREDENTIALS_FILE'], str(self.home / 'credentials'))
        self.assertEqual(actual['AWS_EC2_METADATA_DISABLED'], 'true')
        for name in poison.keys() - {'AWS_ACCESS_KEY_ID', 'AWS_SHARED_CREDENTIALS_FILE'}:
            self.assertNotIn(name, actual)
        self.assertNotIn('AWS_SESSION_TOKEN', actual)
        self.assertEqual(guest.environment(self.home, 'k', 's', 't')['AWS_SESSION_TOKEN'], 't')

    def test_only_fixed_endpoint_and_verified_ca_arguments(self):
        for port in guest.PORTS:
            argv = guest.arguments(port, self.home / 'ca.pem')
            self.assertIn('https://127.0.0.1:' + str(port), argv)
            self.assertNotIn('--no-verify-ssl', argv)
            self.assertNotIn('--no-sign-request', argv)
            self.assertEqual(argv[-2:], ['sts', 'get-caller-identity'])
        for port in (0, 443, 19445, '19443', '19443 --debug'):
            with self.assertRaises(ValueError):
                guest.arguments(port, self.home / 'ca.pem')
        with self.assertRaises(ValueError):
            guest.environment(self.home, 'bad\x00key', 'secret')

    def test_policy_rejection_errors_distinguish_closed_ports_and_timeouts(self):
        for error, expected in [(errno.EPERM, True), (errno.EACCES, True),
                                (errno.EHOSTUNREACH, True), (errno.ENETUNREACH, True), (errno.ECONNREFUSED, False),
                                (errno.ETIMEDOUT, False)]:
            with self.subTest(error=error), patch.object(guest.socket, 'socket') as socket:
                socket.return_value.__enter__.return_value.connect.side_effect = OSError(error, 'synthetic')
                self.assertEqual(guest.denied(('127.0.0.1', 19445)), expected)


class VMConfigurationTests(unittest.TestCase):
    def test_readiness_retries_timeout_and_nonready_checks_before_success(self):
        clock = [0.0]
        def check(argv, **kwargs):
            self.assertEqual(argv[-1], 'test -f /run/bsdcli-ready')
            self.assertEqual(kwargs['timeout'], 10)
            for stream in ('stdin', 'stdout', 'stderr'):
                self.assertEqual(kwargs[stream], subprocess.DEVNULL)
            attempts.append(argv)
            if len(attempts) == 1:
                clock[0] += kwargs['timeout']
                raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
            return subprocess.CompletedProcess(argv, 1 if len(attempts) == 2 else 0)
        attempts = []
        with patch.object(vm.subprocess, 'run', side_effect=check), \
                patch.object(vm.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(vm.time, 'sleep', side_effect=lambda n: clock.__setitem__(0, clock[0] + n)):
            vm.wait_guest_ready(Path('/private/tmp/lab'), 22100, Mock(poll=Mock(return_value=None)), 1800)
        self.assertEqual(len(attempts), 3)
        self.assertEqual(clock[0], 16)

    def test_readiness_deadlines_and_vm_exit_fail_closed(self):
        for deadline, expected in ((1800, 900), (7, 7)):
            clock = [0.0]
            def timeout(argv, **kwargs):
                self.assertGreater(kwargs['timeout'], 0)
                self.assertLessEqual(kwargs['timeout'], 10)
                self.assertLessEqual(clock[0] + kwargs['timeout'], expected)
                clock[0] += kwargs['timeout']
                raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
            with self.subTest(deadline=deadline), patch.object(vm.subprocess, 'run', side_effect=timeout), \
                    patch.object(vm.time, 'monotonic', side_effect=lambda: clock[0]), \
                    patch.object(vm.time, 'sleep', side_effect=lambda n: clock.__setitem__(0, clock[0] + n)):
                with self.assertRaisesRegex(RuntimeError, 'offline guest readiness failed'):
                    vm.wait_guest_ready(Path('/private/tmp/lab'), 22100, Mock(poll=Mock(return_value=None)), deadline)
            self.assertEqual(clock[0], expected)
        with patch.object(vm.subprocess, 'run') as run:
            with self.assertRaisesRegex(RuntimeError, 'offline guest readiness failed'):
                vm.wait_guest_ready(Path('/private/tmp/lab'), 22100, Mock(poll=Mock(return_value=1)), time.monotonic() + 1800)
            run.assert_not_called()

    def test_readiness_success_after_deadline_does_not_qualify(self):
        clock = [0.0]
        def late(argv, **_kwargs):
            clock[0] = 901
            return subprocess.CompletedProcess(argv, 0)
        with patch.object(vm.subprocess, 'run', side_effect=late), \
                patch.object(vm.time, 'monotonic', side_effect=lambda: clock[0]), patch.object(vm.time, 'sleep'):
            with self.assertRaisesRegex(RuntimeError, 'offline guest readiness failed'):
                vm.wait_guest_ready(Path('/private/tmp/lab'), 22100, Mock(poll=Mock(return_value=None)), 1800)

    def test_qemu_has_one_restricted_backend_and_private_management_forward(self):
        argv = vm.qemu_args(Path('/private/tmp/lab'), 22100)
        self.assertEqual(argv.count('-netdev'), 1)
        self.assertEqual(argv.count('-device'), 1)
        backend = argv[argv.index('-netdev') + 1]
        self.assertEqual(backend, 'user,id=restricted,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:22100-:22')
        self.assertEqual(argv[argv.index('-m') + 1], '2048')
        self.assertEqual(argv[argv.index('-smp') + 1], '2')
        self.assertNotIn('-virtfs', argv)
        self.assertNotIn('-nic', argv)
        with self.assertRaises(ValueError):
            vm.qemu_args(Path('/tmp/lab,net=evil'), 22100)

    def test_ssh_cannot_inherit_agents_host_profiles_or_proxy_commands(self):
        argv = vm.ssh_args(Path('/private/tmp/lab'), 22100)
        for option in ('IdentityAgent=none', 'ForwardAgent=no', 'ForwardX11=no',
                       'StrictHostKeyChecking=yes', 'ProxyCommand=none', 'ProxyJump=none'):
            self.assertIn(option, argv)
        self.assertEqual(argv[argv.index('-F') + 1], '/dev/null')
        self.assertNotIn('-A', argv)
        self.assertNotIn('-D', argv)

    def test_seed_has_nonroot_cli_user_firewall_no_packages_and_pinned_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / 'guest-key').write_text('synthetic-private-lab-input')
            (run / 'guest-key.pub').write_text('synthetic-public-lab-input')
            config = json.loads(vm.cloud_config(run, 'synthetic-public-key').split('\n', 1)[1])
        self.assertFalse(config['package_update'])
        self.assertFalse(config['package_upgrade'])
        self.assertNotIn('packages', config)
        cli_user = next(u for u in config['users'] if u['name'] == 'bsdcli')
        self.assertEqual(cli_user['uid'], 1001)
        self.assertNotIn('sudo', cli_user)
        files = {f['path']: f for f in config['write_files']}
        nft = files['/etc/nftables-bsdcli.conf']['content']
        self.assertIn('meta skuid 1001 ip daddr 127.0.0.1 tcp dport { 19443, 19444 } accept', nft)
        self.assertIn('meta skuid 1001 counter reject with icmpx type admin-prohibited', nft)
        sshd = files['/etc/ssh/sshd_config.d/00-bsdcli.conf']['content']
        self.assertIn('PermitListen 127.0.0.1:19443 127.0.0.1:19444', sshd)
        self.assertIn('AllowTcpForwarding remote', sshd)
        stage = files['/usr/local/lib/bsdcli-stage.py']['content']
        compile(stage, '<stage>', 'exec')
        self.assertIn(guest.CLI_SHA256, stage)
        self.assertNotIn('aws/install', stage)
        self.assertIn("subprocess.run(['umount','/mnt/bsdseed'],check=True)", stage)
        self.assertIn(['mkdir', '-p', '-m', '0700', '/mnt/bsdseed'], config['runcmd'])
        self.assertIn('snapd.service', config['runcmd'][0])

    def test_unverified_inputs_reject_before_signature_tool_or_boot(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(vm, 'checked') as checked:
            with self.assertRaises(ValueError):
                vm.validate(Path(tmp), Path(tmp))
            checked.assert_not_called()

    def test_real_sdk_signature_proves_synthetic_secret_binding(self):
        # Independent reviewed Go SDK signature, not generated by the implementation.
        vector = json.loads((TOOLS.parent / 'testdata/sdk-vectors.json').read_text())['vectors'][0]
        headers = {k: v[0] for k, v in vector['headers'].items()}
        body = vector['body'].encode()
        host = 'sts.bsdcloud.test:9444'
        headers['Host'] = host
        headers['Content-Length'] = str(len(body))
        self.assertTrue(vm.synthetic_binding(headers, body, host))
        for field, value in [('Host', 'wrong-host'), ('X-Amz-Date', '20261002T120000Z'),
                             ('Content-Type', 'application/json'),
                             ('Authorization', headers['Authorization'][:-1] + '0')]:
            changed = {**headers, field: value}
            self.assertFalse(vm.synthetic_binding(changed, body, host))
        self.assertFalse(vm.synthetic_binding(headers, body + b'&tampered=true', host))

    def test_terminate_waits_for_process_cleanup(self):
        process = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(30)'])
        vm.terminate(process)
        self.assertIsNotNone(process.poll())
        vm.terminate(process)

    def test_cleanup_attempts_every_resource_after_failure(self):
        events = []
        class Broken:
            def close(self):
                events.append('broken')
                raise OSError('synthetic cleanup failure')
        class Good:
            def close(self):
                events.append('good')
        with patch.object(vm, 'terminate', side_effect=lambda p: events.append(p)):
            self.assertFalse(vm.cleanup(('forward', 'vm'), (Broken(), Good())))
        self.assertEqual(events, ['forward', 'vm', 'broken', 'good'])

    def test_failed_malformed_and_interrupted_guest_runs_destroy_inputs(self):
        failures = [('boot', RuntimeError('offline guest readiness failed'))] + [
            ('guest', failure) for failure in (RuntimeError('synthetic transport failure'), KeyboardInterrupt(),
                b'not-json', {'passed': True, 'cases': {}}, {'passed': True, 'cases': {'unknown': True}})]
        for stage, failure in failures:
            with self.subTest(failure=type(failure).__name__), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                image, archive = root / 'image', root / 'archive'
                image.write_bytes(b'synthetic-base')
                archive.write_bytes(b'synthetic-client')
                processes, fixtures = [], []
                workflow = Mock()
                class Process:
                    def __init__(self, *_args, **_kwargs):
                        self.returncode = None
                        processes.append(self)
                    def poll(self):
                        return self.returncode
                    def terminate(self):
                        self.returncode = -signal.SIGTERM
                    def wait(self, **_kwargs):
                        return self.returncode
                class Fixture:
                    port = 30000
                    def __init__(self, *_args, **_kwargs):
                        self.closed = False
                        fixtures.append(self)
                    def close(self):
                        self.closed = True
                def checked(argv, **_kwargs):
                    if argv[0] == 'ssh-keygen':
                        key = Path(argv[-1])
                        key.write_text('synthetic-key-input')
                        Path(str(key) + '.pub').write_text('synthetic-public-input')
                    if argv[0] == 'ssh':
                        if 'bsdcli-guest.py' in argv[-1]:
                            if isinstance(failure, BaseException):
                                raise failure
                            return failure if isinstance(failure, bytes) else json.dumps(failure).encode()
                        if 'nft -j' in argv[-1]:
                            return b'{"nftables":[{"rule":{"expr":[{"counter":{"packets":7}}]}}]}'
                        return b'kernel\nnft\niptables\nssh\npython\n'
                    return b''
                with patch.object(vm, 'validate', return_value=(image, archive, 'synthetic-version')), \
                        patch.object(vm, 'digest', return_value='a' * 64), \
                        patch.object(vm.shutil, 'which', return_value='/synthetic/qemu'), \
                        patch.object(vm, 'checked', side_effect=checked), \
                        patch.object(vm, 'certificate', return_value='synthetic-public-ca'), \
                        patch.object(vm, 'Fixture', Fixture), \
                        patch.object(vm.subprocess, 'Popen', Process), \
                        patch.object(vm.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)), \
                        patch.object(vm, 'wait_guest_ready', side_effect=failure if stage == 'boot' else None), \
                        patch.object(vm.time, 'sleep'), patch.object(vm.os, 'getuid', return_value=501):
                    with self.assertRaises((RuntimeError, KeyboardInterrupt, ValueError)):
                        vm.qualify(SimpleNamespace(image_dir=root, artifact_dir=root), execute=workflow)
                workflow.assert_not_called()
                self.assertEqual(len(processes), 1 if stage == 'boot' else 2)
                self.assertTrue(all(p.poll() is not None for p in processes))
                self.assertEqual(len(fixtures), 0 if stage == 'boot' else 2)
                self.assertTrue(all(f.closed for f in fixtures))
                self.assertEqual(list(root.glob('bsdcli-run-*')), [])


if __name__ == '__main__':
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Manual offline QEMU qualification; no fixture credentials or AWS calls."""
import argparse
import base64
import hashlib
import hmac
import importlib.util
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
from pathlib import Path
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
GUEST = ROOT / 'tools/cli-guest.py'
IMAGE_PIN = ROOT / 'docs/engineering/cli-vm-artifacts.json'
CLI_PIN = ROOT / 'docs/engineering/awscli-artifact-review.json'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def checked(argv, timeout=60, data=None):
    # Reuse independent process-group/output limits for preparation and management.
    spec = importlib.util.spec_from_file_location('cli_guest_boundary', GUEST)
    boundary = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(boundary)
    env = {'PATH': os.environ['PATH'], 'LANG': 'C', 'LC_ALL': 'C'}
    rc, out, err = boundary.bounded(argv, env, ROOT, timeout=timeout,
                                    data=data, max_timeout=300)
    if rc:
        raise RuntimeError('VM preparation/management command failed')
    return out


def validate(image_dir, artifact_dir):
    image = json.loads(IMAGE_PIN.read_text())
    cli = json.loads(CLI_PIN.read_text())['artifact']
    image_path = image_dir / 'ubuntu-24.04-server-cloudimg-amd64.img'
    inputs = [(image_path, image['image']['sha256']),
              (image_dir / 'SHA256SUMS', image['image']['sums_sha256']),
              (image_dir / 'SHA256SUMS.gpg', image['image']['signature_sha256']),
              (image_dir / 'ubuntu-cloud-key.asc', image['image']['public_key_sha256']),
              (image_dir / 'image.manifest', image['image']['manifest_sha256']),
              (artifact_dir / 'awscli-exe-linux-x86_64-2.37.7.zip', cli['sha256']),
              (artifact_dir / 'awscli-exe-linux-x86_64-2.37.7.zip.sig', cli['signature_sha256']),
              (artifact_dir / 'awscli-public-key.asc', cli['public_key_sha256'])]
    for path, expected in inputs:
        if path.is_symlink() or not path.is_file() or digest(path) != expected:
            raise ValueError('unverified input')
    with tempfile.TemporaryDirectory(prefix='bsdcli-gpg-') as tmp:
        for key, signature, content, fingerprint in (
                (inputs[3][0], inputs[2][0], inputs[1][0], image['image']['signer_fingerprint']),
                (inputs[7][0], inputs[6][0], inputs[5][0], cli['signer_fingerprint'])):
            checked(['gpg', '--homedir', tmp, '--batch', '--import', str(key)])
            status = checked(['gpg', '--homedir', tmp, '--batch', '--status-fd', '1',
                              '--verify', str(signature), str(content)])
            if b'[GNUPG:] VALIDSIG ' + fingerprint.encode() + b' ' not in status:
                raise ValueError('signature fingerprint mismatch')
    version = checked(['qemu-system-x86_64', '--version']).decode().splitlines()[0]
    if version != 'QEMU emulator version ' + image['qemu_version']:
        raise ValueError('unreviewed QEMU version')
    return image_path, inputs[5][0], version


def ssh_args(run, port):
    return ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'UserKnownHostsFile=' + str(run / 'known_hosts'),
            '-o', 'ConnectTimeout=5', '-o', 'ConnectionAttempts=1',
            '-o', 'ProxyCommand=none', '-o', 'ProxyJump=none',
            '-i', str(run / 'client-key'), '-p', str(port)]


def cloud_config(run, public_key):
    # All keys here are ephemeral lab keys, kept in a private temporary seed.
    guest_key = (run / 'guest-key').read_text()
    guest_public = (run / 'guest-key.pub').read_text()
    config = {'hostname': 'bsdcli-offline', 'manage_etc_hosts': False,
              'ssh_pwauth': False, 'disable_root': True,
              'package_update': False, 'package_upgrade': False,
              'ssh_keys': {'ed25519_private': guest_key, 'ed25519_public': guest_public},
              'users': [{'name': 'bsdmgmt', 'uid': 1000, 'lock_passwd': True,
                         'sudo': ['ALL=(ALL) NOPASSWD:ALL'], 'shell': '/bin/bash',
                         'ssh_authorized_keys': [public_key]},
                        {'name': 'bsdcli', 'uid': 1001, 'lock_passwd': True,
                         'shell': '/bin/bash'}],
              'write_files': [
                  {'path': '/usr/local/lib/bsdcli-guest.py', 'permissions': '0555',
                   'encoding': 'b64', 'content': base64.b64encode(GUEST.read_bytes()).decode()},
                  {'path': '/etc/ssh/sshd_config.d/00-bsdcli.conf', 'permissions': '0600',
                   'content': 'AllowUsers bsdmgmt\nPasswordAuthentication no\nPermitRootLogin no\nAllowAgentForwarding no\nX11Forwarding no\nAllowTcpForwarding remote\nGatewayPorts no\nPermitListen 127.0.0.1:19443 127.0.0.1:19444\n'},
                  {'path': '/etc/nftables-bsdcli.conf', 'permissions': '0600',
                   'content': 'table inet bsdcli {\n chain output {\n type filter hook output priority -100; policy accept;\n meta skuid 1001 ip daddr 127.0.0.1 tcp dport { 19443, 19444 } accept\n meta skuid 1001 counter reject with icmpx type admin-prohibited\n }\n}\n'},
                  {'path': '/usr/local/lib/bsdcli-stage.py', 'permissions': '0500',
                   'content': stage_source()}],
              'runcmd': [
                  ['systemctl', 'mask', '--now', 'apt-daily.timer', 'apt-daily-upgrade.timer',
                   'unattended-upgrades.service', 'snapd.service', 'snapd.socket',
                   'snapd.seeded.service', 'fwupd-refresh.timer'],
                  ['mkdir', '-p', '-m', '0700', '/mnt/bsdseed'],
                  ['mount', '-o', 'ro', '/dev/sr0', '/mnt/bsdseed'],
                  ['python3', '/usr/local/lib/bsdcli-stage.py']]}
    return '#cloud-config\n' + json.dumps(config, indent=2) + '\n'


def stage_source():
    pin = json.loads(CLI_PIN.read_text())['artifact']
    return '''import hashlib,pathlib,subprocess,zipfile,os
archive=pathlib.Path('/mnt/bsdseed/cli.zip')
assert hashlib.sha256(archive.read_bytes()).hexdigest()==''' + repr(pin['sha256']) + '''
root=pathlib.Path('/opt/bsdcli'); root.mkdir(mode=0o755)
with zipfile.ZipFile(archive) as z:
 for entry in z.infolist():
  path=pathlib.PurePosixPath(entry.filename)
  assert not path.is_absolute() and '..' not in path.parts
  assert ((entry.external_attr >> 16) & 0o170000) != 0o120000
 z.extractall(root)
assert hashlib.sha256((root/'aws/dist/aws').read_bytes()).hexdigest()==''' + repr(pin['executable_sha256']['aws/dist/aws']) + '''
for path in root.rglob('*'):
 path.chmod(0o555 if path.is_dir() or path.name in ('aws','aws_completer') else 0o444)
pathlib.Path('/home/bsdcli').chmod(0o700)
subprocess.run(['nft','-f','/etc/nftables-bsdcli.conf'],check=True)
subprocess.run(['sshd','-t'],check=True)
subprocess.run(['systemctl','restart','ssh'],check=True)
subprocess.run(['umount','/mnt/bsdseed'],check=True)
pathlib.Path('/mnt/bsdseed').rmdir()
pathlib.Path('/run/bsdcli-ready').write_text('ready')
'''


def qemu_args(run, port):
    if ',' in str(run):
        raise ValueError('unsupported VM path')
    return ['qemu-system-x86_64', '-machine', 'q35', '-accel', 'tcg,thread=multi',
            '-cpu', 'max', '-smp', '2', '-m', '2048', '-display', 'none',
            '-monitor', 'none', '-serial', 'file:' + str(run / 'serial.log'),
            '-drive', 'file=' + str(run / 'overlay.qcow2') + ',format=qcow2,if=virtio',
            '-drive', 'file=' + str(run / 'seed.iso') + ',format=raw,media=cdrom,readonly=on',
            '-netdev', 'user,id=restricted,restrict=on,ipv6=off,hostfwd=tcp:127.0.0.1:' + str(port) + '-:22',
            '-device', 'virtio-net-pci,netdev=restricted', '-no-reboot']


def certificate(run, name):
    conf = run / (name + '.cnf')
    conf.write_text('[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=127.0.0.1\n[ext]\nsubjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n')
    checked(['openssl', 'req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', str(run / (name + '.key')), '-out', str(run / (name + '.pem')),
             '-days', '1', '-config', str(conf)])
    return (run / (name + '.pem')).read_text()


def synthetic_binding(headers, body, expected_host):
    """Independent HMAC check for the synthetic qualification POST only."""
    auth = re.fullmatch(r'AWS4-HMAC-SHA256 Credential=(TESTKEY00000000000001)/(\d{8}/us-east-1/sts/aws4_request), SignedHeaders=([a-z;-]+), Signature=([0-9a-f]{64})',
                        headers.get('Authorization', ''))
    if not auth or headers.get('Host') != expected_host:
        return False
    scope, names, signature = auth.group(2, 3, 4)
    names = names.split(';')
    if names != sorted(set(names)) or not {'host', 'x-amz-date', 'content-type'} <= set(names):
        return False
    timestamp = headers.get('X-Amz-Date', '')
    if not re.fullmatch(r'\d{8}T\d{6}Z', timestamp) or timestamp[:8] != scope[:8]:
        return False
    if body != b'Action=GetCallerIdentity&Version=2011-06-15':
        return False
    values = {key.lower(): value for key, value in headers.items()}
    if any(name not in values for name in names):
        return False
    canonical_headers = ''.join(name + ':' + ' '.join(values[name].split()) + '\n' for name in names)
    canonical = 'POST\n/\n\n' + canonical_headers + '\n' + ';'.join(names) + '\n' + hashlib.sha256(body).hexdigest()
    string_to_sign = 'AWS4-HMAC-SHA256\n' + timestamp + '\n' + scope + '\n' + hashlib.sha256(canonical.encode()).hexdigest()
    key = b'AWS4synthetic-fixture-secret'
    for part in scope.split('/'):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return hmac.compare_digest(signature, hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest())


class Fixture:
    """Synthetic TLS response server: never owns real fixture credentials."""
    def __init__(self, run, redirect=False):
        self.requests = 0
        self.redirects = 0
        self.binding = True
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                fixture.requests += 1
                body = self.rfile.read(min(int(self.headers.get('Content-Length', '0')), 65536))
                expected_host = '127.0.0.1:19444' if redirect else '127.0.0.1:19443'
                fixture.binding &= self.path == '/' and synthetic_binding(self.headers, body, expected_host)
                if redirect and fixture.requests == 2:
                    fixture.redirects += 1
                    self.send_response(302)
                    self.send_header('Location', 'https://127.0.0.1:19445/')
                    body = b''
                else:
                    self.send_response(403)
                    body = b'<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>InvalidClientTokenId</Code><Message>Synthetic qualification only</Message></Error><RequestId>qualification</RequestId></ErrorResponse>'
                self.send_header('Content-Type', 'text/xml')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(run / 'fixture.pem', run / 'fixture.key')
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_port
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=5)


def terminate(process):
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def cleanup(processes, fixtures):
    clean = True
    # Attempt every cleanup stage, including VM destruction after a forward/server failure.
    for function, resource in ([(terminate, p) for p in processes]
                               + [(lambda fixture: fixture.close(), f) for f in fixtures]):
        try:
            function(resource)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            clean = False
    return clean


def wait_guest_ready(run, port, process, deadline):
    """Retry individual SSH timeouts within the unchanged boot/run deadlines."""
    boot_deadline = min(deadline, time.monotonic() + 900)
    while process.poll() is None:
        remaining = boot_deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            result = subprocess.run(ssh_args(run, port) + ['bsdmgmt@127.0.0.1', 'test -f /run/bsdcli-ready'],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=min(10, remaining))
        except subprocess.TimeoutExpired:
            # subprocess.run has killed/reaped this check; the guest may still be booting.
            pass
        else:
            if result.returncode == 0 and time.monotonic() < boot_deadline:
                return
        time.sleep(min(3, max(0, boot_deadline - time.monotonic())))
    raise RuntimeError('offline guest readiness failed')


def qualify(args, execute=None):
    if os.getuid() == 0:
        raise ValueError('VM host must be unprivileged')
    image_path, archive, version = validate(args.image_dir.resolve(), args.artifact_dir.resolve())
    deadline = time.monotonic() + 1800
    report = {'schema': 'm1-cli-isolation-v1', 'passed': False, 'cases': {},
              'image_sha256': digest(image_path), 'cli_archive_sha256': digest(archive),
              'guest_helper_sha256': digest(GUEST), 'host_helper_sha256': digest(Path(__file__)),
              'qemu_version': version, 'qemu_sha256': digest(Path(shutil.which('qemu-system-x86_64'))),
              'scope': 'synthetic qualification only; no fixture credentials or AWS calls'}
    run_path = None
    with tempfile.TemporaryDirectory(prefix='bsdcli-run-', dir=args.image_dir) as tmp:
        run = Path(tmp)
        run_path = run
        vm = tunnel = None
        fixtures = []
        try:
            for name in ('client-key', 'guest-key'):
                checked(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(run / name)])
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                port = sock.getsockname()[1]
            (run / 'known_hosts').write_text('[127.0.0.1]:' + str(port) + ' ' + (run / 'guest-key.pub').read_text())
            seed = run / 'seed'
            seed.mkdir(mode=0o700)
            (seed / 'meta-data').write_text('instance-id: bsdcli-' + run.name + '\nlocal-hostname: bsdcli-offline\n')
            (seed / 'user-data').write_text(cloud_config(run, (run / 'client-key.pub').read_text()))
            shutil.copyfile(archive, seed / 'cli.zip')
            checked(['xorriso', '-as', 'mkisofs', '-quiet', '-V', 'cidata', '-J', '-r',
                     '-o', str(run / 'seed.iso'), str(seed)])
            checked(['qemu-img', 'create', '-f', 'qcow2', '-F', 'qcow2', '-b', str(image_path),
                     str(run / 'overlay.qcow2')])
            checked(['qemu-img', 'resize', str(run / 'overlay.qcow2'), '8G'])
            with (run / 'vm.log').open('wb') as vm_log:
                vm = subprocess.Popen(qemu_args(run, port), stdout=vm_log, stderr=vm_log)
                wait_guest_ready(run, port, vm, deadline)
                ca = certificate(run, 'fixture')
                wrong_ca = certificate(run, 'wrong')
                fixtures = [Fixture(run), Fixture(run, redirect=True)]
                forward = ['-o', 'ExitOnForwardFailure=yes', '-o', 'ServerAliveInterval=5',
                           '-o', 'ServerAliveCountMax=2', '-N']
                for guest_port, fixture in zip((19443, 19444), fixtures):
                    forward += ['-R', '127.0.0.1:' + str(guest_port) + ':127.0.0.1:' + str(fixture.port)]
                tunnel = subprocess.Popen(ssh_args(run, port) + forward + ['bsdmgmt@127.0.0.1'],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(1)
                if tunnel.poll() is not None:
                    raise RuntimeError('fixed SSH forwards failed')
                metadata = checked(ssh_args(run, port) + ['bsdmgmt@127.0.0.1',
                    'uname -r; dpkg-query -W nftables iptables openssh-server python3; sudo nft list table inet bsdcli'])
                report['guest_environment_sha256'] = hashlib.sha256(metadata).hexdigest()
                report['guest_kernel'] = metadata.decode().splitlines()[0]
                report['guest_packages'] = metadata.decode().splitlines()[1:5]
                # Deliberately poison the incoming environment; guest commands create their own.
                command = 'sudo -u bsdcli env AWS_PROFILE=poison HTTPS_PROXY=http://127.0.0.1:19445 AWS_ACCESS_KEY_ID=poison AWS_WEB_IDENTITY_TOKEN_FILE=/nonexistent AWS_CONTAINER_CREDENTIALS_FULL_URI=http://169.254.169.254/ /usr/bin/python3 /usr/local/lib/bsdcli-guest.py'
                output = checked(ssh_args(run, port) + ['bsdmgmt@127.0.0.1', command],
                                 timeout=min(300, max(1, deadline - time.monotonic())),
                                 data=json.dumps({'ca': ca, 'wrong_ca': wrong_ca}).encode())
                firewall = checked(ssh_args(run, port) + ['bsdmgmt@127.0.0.1', 'sudo nft -j list table inet bsdcli'])
                rules = json.loads(firewall)['nftables']
                counters = [expr['counter']['packets'] for item in rules if 'rule' in item
                            for expr in item['rule']['expr'] if 'counter' in expr]
                report['cases']['firewall-denials-observed'] = len(counters) == 1 and counters[0] >= 5
                guest_report = json.loads(output)
                if set(guest_report) != {'passed', 'cases'} or not isinstance(guest_report['cases'], dict):
                    raise ValueError('malformed guest report')
                expected = {'deny-other-loopback-listener', 'deny-host-gateway', 'deny-dns-tcp',
                    'deny-dns-udp', 'deny-metadata', 'deny-external', 'deny-ipv6-loopback',
                    'forbidden-listener-uncontacted', 'pinned-cli-version', 'verified-tls-endpoint-19443',
                    'verified-tls-endpoint-19444', 'wrong-ca-rejects', 'redirect-does-not-succeed',
                    'redirect-listener-uncontacted', 'private-input-modes', 'fresh-environment',
                    'private-input-cleanup', 'wall-clock-kill', 'output-overflow-kill',
                    'descendant-kill', 'core-dumps-disabled', 'staging-keys-inaccessible'}
                if set(guest_report['cases']) != expected or guest_report['passed'] is not all(guest_report['cases'].values()):
                    raise ValueError('incomplete guest report')
                if any(type(v) is not bool for v in guest_report['cases'].values()):
                    raise ValueError('malformed case result')
                report['cases'].update(guest_report['cases'])
                report['cases']['synthetic-credential-binding'] = all(f.binding for f in fixtures) and all(f.requests > 0 for f in fixtures)
                report['cases']['redirect-served-once'] = fixtures[1].redirects == 1 and fixtures[1].requests == 2
                report['cases']['overall-deadline'] = time.monotonic() < deadline
                if execute is not None:
                    if not all(report['cases'].values()):
                        raise RuntimeError('workflow qualification gate failed')
                    terminate(tunnel)
                    if not cleanup((), fixtures):
                        raise RuntimeError('synthetic server teardown failed')
                    fixtures = []
                    # Callback owns the real fixture and forwards; outer finally still owns the VM.
                    execute(run, port, deadline)
                    report['cases']['overall-deadline'] = time.monotonic() < deadline
        finally:
            clean = cleanup((tunnel, vm), fixtures)
            report['cases']['vm-and-forward-stopped'] = clean and all(p is None or p.poll() is not None for p in (vm, tunnel))
    report['cases']['private-run-cleanup'] = not run_path.exists()
    report['passed'] = bool(report['cases']) and all(report['cases'].values())
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--image-dir', required=True, type=Path)
    parser.add_argument('--artifact-dir', required=True, type=Path)
    try:
        args = parser.parse_args()
        def interrupt(_signum, _frame):
            raise InterruptedError('qualification interrupted')
        signal.signal(signal.SIGTERM, interrupt)
        signal.signal(signal.SIGALRM, interrupt)
        signal.alarm(1800)
        try:
            report = qualify(args)
        finally:
            signal.alarm(0)
        print(json.dumps(report, indent=2))
        return 0 if report['passed'] else 1
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, KeyboardInterrupt, subprocess.SubprocessError):
        print('Offline CLI qualification failed; no acceptance result.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

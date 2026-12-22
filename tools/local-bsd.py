#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Disposable, loopback-only QEMU checkpoints using reviewed builder images."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / 'tools/local-bsd-images.json').read_text())


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def verify_image(directory, osname):
    pin = PINS[osname.lower()]
    for name, asset in pin['assets'].items():
        path = directory / name
        if path.is_symlink() or digest(path) != asset['sha256']:
            raise ValueError('local BSD asset checksum mismatch')
    image = directory / (osname.lower() + '-' + pin['release'] + '.qcow2')
    if image.is_symlink() or digest(image) != pin['qcow2_sha256']:
        raise ValueError('local BSD baseline checksum mismatch')
    return image


def fetch(osname):
    pin = PINS[osname.lower()]
    directory = ROOT / '.tools/local-bsd' / osname.lower()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name, asset in pin['assets'].items():
        path = directory / name
        if path.exists() and not path.is_symlink() and digest(path) == asset['sha256']:
            continue
        temporary = path.with_suffix('.part')
        request = urllib.request.Request(asset['url'], headers={'User-Agent': 'aervium-local-bsd'})
        with urllib.request.urlopen(request, timeout=60) as response, temporary.open('wb') as output:
            while block := response.read(1 << 20):
                output.write(block)
        if digest(temporary) != asset['sha256']:
            temporary.unlink()
            raise ValueError('downloaded BSD asset checksum mismatch')
        temporary.replace(path)
        path.chmod(0o600)
    image = directory / (osname.lower() + '-' + pin['release'] + '.qcow2')
    if not image.exists() or image.is_symlink() or digest(image) != pin['qcow2_sha256']:
        temporary = image.with_suffix('.part')
        with temporary.open('wb') as output:
            subprocess.run(['zstd', '-dc', str(image) + '.zst'], stdout=output, check=True, timeout=600)
        if digest(temporary) != pin['qcow2_sha256']:
            temporary.unlink()
            raise ValueError('expanded BSD image checksum mismatch')
        temporary.replace(image)
        image.chmod(0o400)
    verify_image(directory, osname)
    return directory, image


def qemu_command(image, port, work):
    # One profile supplies both QEMU resources and reported local provenance.
    profile = native_module().LOCAL_VM_PROFILE
    # Explicit TCG for AMD64 on ARM; never silently label emulation performance.
    return ['qemu-system-x86_64', '-machine', 'pc,accel=tcg,hpet=off,smm=off', '-cpu', 'max',
            '-smp', str(profile['cpu']), '-m', str(profile['memory_mib']), '-snapshot', '-display', 'none', '-monitor', 'none',
            '-serial', 'file:' + str(work / 'serial.log'), '-rtc', 'base=utc,clock=host',
            '-netdev', 'user,id=net0,net=192.168.122.0/24,host=192.168.122.1,dns=192.168.122.3,dhcpstart=192.168.122.254,ipv6=off,hostfwd=tcp:127.0.0.1:' + str(port) + '-192.168.122.254:22',
            '-device', 'virtio-net-pci,netdev=net0', '-device', 'virtio-balloon-pci',
            '-object', 'rng-builtin,id=rng0', '-device', 'virtio-rng-pci,rng=rng0',
            '-drive', 'file=' + str(image) + ',format=qcow2,if=virtio']


def ssh_config(path, osname, port, key, work):
    def quoted(value):
        return '"' + str(value).replace('\\', '\\\\').replace('"', '\\"') + '"'
    path.write_text('Host ' + osname.lower() + '\n  HostName 127.0.0.1\n  User root\n  Port ' + str(port)
                    + '\n  IdentityFile ' + quoted(key) + '\n  IdentitiesOnly yes\n  IdentityAgent none'
                    + '\n  StrictHostKeyChecking accept-new\n  UserKnownHostsFile ' + quoted(work / 'known_hosts')
                    + '\n  BatchMode yes\n  ConnectTimeout 5\n  LogLevel ERROR\n')


def connection(config, osname, command, data=None, timeout=30):
    return subprocess.run(['ssh', '-F', str(config), osname.lower(), command],
                          input=data, capture_output=True, timeout=timeout)


def prepare_openbsd_workspace(config, args):
    """Stage on persistent /home, keeping the original candidate path aliases."""
    candidates = [ROOT.resolve()]
    for name in ('conformance', 'previous_core'):
        if getattr(args, name, None):
            candidates.append(getattr(args, name).resolve())
    prefix = Path(os.path.commonpath(candidates))
    storage = Path('/home/aervium-native-workspace')
    if (len(prefix.parts) < 3 or storage.is_relative_to(prefix)
            or any(prefix.is_relative_to(path) for path in (Path('/tmp'), Path('/var/run'), Path('/var/tmp')))):
        raise ValueError('candidate workspace prefix is too broad')
    # The rotated, disposable guest has no host filesystem mount. Never replace
    # an existing guest path, and never rewrite a tracked candidate file.
    script = '\n'.join([
        'set -eu',
        'test ! -e ' + shlex.quote(str(prefix)),
        'test ! -L ' + shlex.quote(str(prefix)),
        'test ! -e ' + shlex.quote(str(storage)),
        'test ! -L ' + shlex.quote(str(storage)),
        'install -d -m 700 ' + shlex.quote(str(storage)),
        'mkdir -p ' + shlex.quote(str(prefix.parent)),
        'ln -s ' + shlex.quote(str(storage)) + ' ' + shlex.quote(str(prefix)),
        'df -Pk ' + shlex.quote(str(storage)) + " | awk 'NR == 2 { print $2, $4 }'",
    ])
    response = connection(config, 'OpenBSD', shlex.join(['sh', '-c', script]))
    if response.returncode or not re.fullmatch(rb'[0-9]+ [0-9]+\n', response.stdout):
        raise ValueError('private OpenBSD workspace preparation failed')
    total, available = (int(value) * 1024 for value in response.stdout.split())
    if not 4 << 30 <= available <= total <= 1 << 50:
        raise ValueError('private OpenBSD workspace has insufficient capacity')
    return {'kind': 'private-persistent-home-filesystem',
            'candidate_path_mapping': 'common-prefix-directory-alias',
            'total_bytes': total, 'available_bytes_before_transfer': available,
            'minimum_available_bytes': 4 << 30}


def native_module():
    spec = importlib.util.spec_from_file_location('native_evidence', ROOT / 'tools/native-evidence.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=15)


def run(args):
    report = ROOT / '.tools/native-report' / (args.os.lower() + '.json')
    if args.mode == 'run':
        # A failed new attempt must not leave an older passing receipt at this path.
        report.unlink(missing_ok=True)
        (ROOT / '.tools/native-failures' / report.name).unlink(missing_ok=True)
    directory, image = fetch(args.os)
    native = native_module()
    if args.mode == 'run':
        native.stage(args)
    with tempfile.TemporaryDirectory(prefix='checkpoint-', dir=directory) as temporary:
        work = Path(temporary)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        config = work / 'ssh_config'
        pin = PINS[args.os.lower()]
        bootstrap = directory / (args.os.lower() + '-' + pin['release'] + '-host.id_rsa')
        ssh_config(config, args.os, port, bootstrap, work)
        with (work / 'qemu.log').open('wb') as output:
            process = subprocess.Popen(qemu_command(image, port, work), stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 1200
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise ValueError('local QEMU exited before boot')
                response = connection(config, args.os, 'uname -s; uname -m')
                if response.returncode == 0:
                    if response.stdout.decode().splitlines() != [args.os, 'amd64']:
                        raise ValueError('unexpected local BSD guest')
                    break
                time.sleep(5)
            else:
                raise ValueError('local BSD boot deadline exceeded')
            # Replace the public builder bootstrap credential before source transfer.
            key = work / 'checkpoint.key'
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
                           capture_output=True, check=True, timeout=30)
            response = connection(config, args.os, 'umask 077; mkdir -p /root/.ssh; cat > /root/.ssh/authorized_keys',
                                  data=key.with_suffix('.key.pub').read_bytes())
            if response.returncode:
                raise ValueError('could not rotate local guest bootstrap key')
            ssh_config(config, args.os, port, key, work)
            if connection(config, args.os, 'true').returncode:
                raise ValueError('local guest key rotation failed')
            native.SSH_CONFIG = config
            if args.mode == 'boot-check' and args.os == 'FreeBSD':
                # Full runs perform this check before transfer and again after reboot.
                native.require_freebsd_zfs_root()
            # OpenBSD's builder can retain resolver settings from its build host.
            # Match the explicit QEMU user-network DNS endpoint, inside this VM only.
            response = connection(config, args.os, "printf 'nameserver 192.168.122.3\\n' > /etc/resolv.conf")
            if response.returncode:
                raise ValueError('local guest resolver setup failed')
            if args.mode == 'run':
                workspace = prepare_openbsd_workspace(config, args) if args.os == 'OpenBSD' else None
                native.execute(SimpleNamespace(os=args.os, vm_data=directory, local=True,
                                               actions_dir=None, conformance=args.conformance,
                                               previous_core=args.previous_core, report_dir=work / 'report',
                                               guest_workspace=workspace))
        finally:
            stop(process)
            verify_image(directory, args.os)
        if args.mode == 'boot-check':
            print(args.os + ': checksum-verified AMD64 boot and private SSH rotation passed (TCG; no product acceptance claim).')
        if args.mode == 'run':
            report.parent.mkdir(exist_ok=True)
            report.write_bytes((work / 'report' / report.name).read_bytes())
            print(args.os + ': sanitized local evidence published after VM teardown and baseline verification.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('fetch', 'boot-check', 'run'))
    parser.add_argument('--os', choices=('FreeBSD', 'OpenBSD'), required=True)
    parser.add_argument('--conformance', type=Path)
    parser.add_argument('--previous-core', type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        fetch(args.os) if args.mode == 'fetch' else run(args)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Local BSD checkpoint failed; no passing acceptance report. Raw guest output remains private.')

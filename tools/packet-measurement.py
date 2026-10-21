#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build/pin one opt-in packet primitive test artifact; never executes a guest."""
import argparse
import hashlib
import json
import io
import os
import re
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = 'docs/milestones/M2-bootstrap-control-plane/native-packet-measurement-candidate-v1.json'
PLAN = 'docs/milestones/M2-bootstrap-control-plane/native-packet-measurement-plan-v1.md'
NAME = 'catalog-native-packet-measurement-freebsd-amd64.test'
GUEST = '/var/tmp/aervium-catalog-preparation/' + NAME
ARGS = ['-test.run=^TestNativePacketMeasurement$', '-test.timeout=20s', '--', 'aervium-native-packet-measurement-v1']
OUTPUT = b'{"cases":["ABI","LIMITS","TRUNCATION","EMPTY_EOF","RIGHTS","CANCEL"],"kind":"packet_primitives","version":1}\nPASS\n'
BUILD = ['test', '-c', '-trimpath', '-buildvcs=false', '-ldflags=-buildid=', './internal/catalogprocess']
FIXED = ('internal/catalogprocess/packet_measurement_gate_test.go',
         'internal/catalogprocess/packet_measurement_freebsd_amd64_test.go', '.go-version', 'go.mod', 'LICENSE', 'tools/go-artifacts.json', 'tools/catalog-builder.py',
         'tools/packet-measurement.py', 'tools/tests/test_packet_measurement.py', 'tools/local-bsd.py',
         'tools/native-evidence.py', 'tools/local-bsd-images.json', PLAN,
         'docs/engineering/native-builder-upkeep-v1.md',
         'docs/milestones/M2-bootstrap-control-plane/catalog-native-packet-profile-v1.md')
CAP = 32 << 20


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def regular(path, cap):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= cap:
        raise ValueError('packet artifact/file refused')


def source(path):
    p = Path(path)
    if p.is_absolute() or '..' in p.parts or p.as_posix() != path:
        raise ValueError('packet source path refused')
    full = ROOT / p
    if full.resolve() != ROOT.resolve() / p:
        raise ValueError('packet source alias refused')
    regular(full, 8 << 20)
    return full


def toolchain(archive):
    pins = json.loads((ROOT / 'tools/go-artifacts.json').read_text())
    expected = pins['artifacts']['darwin_arm64']['sha256']
    regular(archive, 256 << 20)
    if digest(archive) != expected:
        raise ValueError('packet compiler archive mismatch')
    goroot = (ROOT / '.tools/go').resolve()
    rows = {}
    with tarfile.open(archive) as tar:
        for member in tar:
            parts = Path(member.name).parts
            if not parts or parts[0] != 'go' or '..' in parts:
                raise ValueError('packet compiler member refused')
            rel = Path(*parts[1:])
            if not member.isfile():
                continue
            path = goroot / rel
            if path.is_symlink() or not path.is_file():
                raise ValueError('packet compiler file refused')
            sha = hashlib.file_digest(tar.extractfile(member), 'sha256').hexdigest()
            if digest(path) != sha:
                raise ValueError('packet compiler bytes mismatch')
            rows[rel.as_posix()] = sha
    actual = set()
    for directory in ('.',):
        for p in (goroot / directory).rglob('*'):
            if p.is_symlink():
                raise ValueError('packet compiler alias refused')
            if p.is_file():
                actual.add(p.relative_to(goroot).as_posix())
    if set(rows) != actual:
        raise ValueError('packet compiler inventory mismatch')
    wire = ''.join(n + '\0' + rows[n] + '\n' for n in sorted(rows)).encode()
    return {'version': pins['version'], 'host': 'darwin/arm64', 'archive_sha256': expected,
            'verified_files': len(rows), 'tree_sha256': hashlib.sha256(wire).hexdigest(),
            'go_sha256': rows['bin/go']}


def objects(data):
    if len(data) > 8 << 20:
        raise ValueError('packet build graph cap')
    decoder = json.JSONDecoder()
    text = data.decode(); offset = 0
    while text[offset:].strip():
        offset += len(text[offset:]) - len(text[offset:].lstrip())
        value, offset = decoder.raw_decode(text, offset)
        yield value


def build(output, archive):
    output.mkdir(mode=0o700)  # exclusive; never overwrite prior evidence
    tc = toolchain(archive)  # authenticate compiler BEFORE invoking it
    env = dict(os.environ, GOOS='freebsd', GOARCH='amd64', CGO_ENABLED='0', GOTOOLCHAIN='local',
               GOENV='off', GOWORK='off', GOFLAGS='-mod=readonly -buildvcs=false', GOPROXY='off', GOSUMDB='off',
               GOCACHE=str(output / 'go-cache'), GOMODCACHE=str(ROOT / '.tools/go-mod-cache'))
    go = ROOT / '.tools/go/bin/go'
    def invoke(args):
        return subprocess.run([str(go), *args], cwd=ROOT, env=env, check=True, capture_output=True, timeout=300).stdout
    version = invoke(['version']).decode().strip()
    if version != 'go version go1.27.3 darwin/arm64':
        raise ValueError('packet compiler version mismatch')
    paths = set(FIXED); generated = {}
    for pkg in objects(invoke(['list', '-deps', '-test', '-json', './internal/catalogprocess'])):
        if pkg.get('Standard'):
            continue
        if pkg.get('Module', {}).get('Path') != 'github.com/gonz0w/aervium-core':
            raise ValueError('packet external module refused')
        directory = Path(pkg['Dir']).resolve()
        for key in ('GoFiles', 'TestGoFiles', 'XTestGoFiles', 'EmbedFiles', 'TestEmbedFiles', 'SFiles', 'SysoFiles'):
            for name in pkg.get(key, []):
                p = directory / name
                if p.resolve().is_relative_to(ROOT.resolve()):
                    paths.add(p.resolve().relative_to(ROOT.resolve()).as_posix())
                elif (pkg['ImportPath'] == 'github.com/gonz0w/aervium-core/internal/catalogprocess.test'
                      and p.resolve().is_relative_to((output / 'go-cache').resolve())
                      and re.fullmatch('[0-9a-f]{64}-d', p.name)):
                    generated['testmain_sha256'] = digest(p)
                else:
                    raise ValueError('packet build source escaped')
    sources = {n: digest(source(n)) for n in sorted(paths)}
    head = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    artifact = output / NAME
    invoke([*BUILD, '-o', str(artifact)])
    regular(artifact, CAP)
    if any(digest(source(n)) != h for n, h in sources.items()) or toolchain(archive) != tc:
        raise ValueError('packet inputs changed while building')
    result = {'schema': 'aervium-native-packet-measurement-v1', 'source_commit': head,
              'source_inventory': sources, 'toolchain': tc, 'generated': generated,
              'build_argv': BUILD, 'target': 'freebsd/amd64', 'cgo_enabled': False,
              'artifact': {'name': NAME, 'bytes': artifact.stat().st_size, 'sha256': digest(artifact)},
              'guest_argv': [GUEST, *ARGS], 'expected_stdout_sha256': hashlib.sha256(OUTPUT).hexdigest(),
              'native_executed': False, 'native_result': None, 'installed_tool_admission': None}
    (output / 'candidate.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def validate(pin, artifact):
    if (set(pin) != {'schema', 'source_commit', 'source_inventory', 'toolchain', 'generated', 'build_argv',
                     'target', 'cgo_enabled', 'artifact', 'guest_argv', 'expected_stdout_sha256',
                     'native_executed', 'native_result', 'installed_tool_admission'}
            or pin['schema'] != 'aervium-native-packet-measurement-v1'
            or not re.fullmatch('[0-9a-f]{40}', pin['source_commit'])
            or pin['target'] != 'freebsd/amd64' or pin['cgo_enabled'] is not False
            or pin['build_argv'] != BUILD or pin['guest_argv'] != [GUEST, *ARGS]
            or pin['expected_stdout_sha256'] != hashlib.sha256(OUTPUT).hexdigest()
            or pin['native_executed'] is not False or pin['native_result'] is not None
            or pin['installed_tool_admission'] is not None):
        raise ValueError('packet candidate profile refused')
    tc = pin['toolchain']
    expected = json.loads((ROOT / 'tools/go-artifacts.json').read_text())['artifacts']['darwin_arm64']['sha256']
    if (set(tc) != {'version', 'host', 'archive_sha256', 'verified_files', 'tree_sha256', 'go_sha256'}
            or tc['version'] != 'go1.27.3' or tc['host'] != 'darwin/arm64' or tc['archive_sha256'] != expected
            or type(tc['verified_files']) is not int or tc['verified_files'] <= 0
            or not re.fullmatch('[0-9a-f]{64}', tc['tree_sha256'])
            or not re.fullmatch('[0-9a-f]{64}', tc['go_sha256'])):
        raise ValueError('packet toolchain profile refused')
    row = pin['artifact']
    if set(row) != {'name', 'bytes', 'sha256'} or row['name'] != NAME or type(row['bytes']) is not int or not 0 < row['bytes'] <= CAP:
        raise ValueError('packet candidate artifact refused')
    if not re.fullmatch('[0-9a-f]{64}', row['sha256']):
        raise ValueError('packet candidate digest refused')
    regular(artifact, CAP)
    if artifact.stat().st_size != row['bytes'] or digest(artifact) != row['sha256']:
        raise ValueError('packet binary mismatch')
    sources = pin['source_inventory']
    if not isinstance(sources, dict) or not set(FIXED) <= set(sources) or not 1 <= len(sources) <= 512:
        raise ValueError('packet candidate source inventory refused')
    for n, sha in sources.items():
        if not re.fullmatch('[0-9a-f]{64}', sha) or digest(source(n)) != sha:
            raise ValueError('packet candidate source mismatch')
    return pin


def load(artifact, custody):
    # Fixed Git authority, no caller-provided expected hash/plan/command option.
    source(PIN)
    raw = (ROOT / PIN).read_bytes()
    if len(raw) > 1 << 20:
        raise ValueError('packet pin cap')
    pin = validate(json.loads(raw), artifact)
    custody.run(['git', '-C', str(ROOT), 'merge-base', '--is-ancestor', pin['source_commit'], 'HEAD'])
    archived = custody.run(['git', '-C', str(ROOT), 'archive', '--format=tar', pin['source_commit'], *sorted(pin['source_inventory'])])[1]
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(archived)) as tar:
        for member in tar:
            if member.isdir():
                continue
            if not member.isfile() or member.name not in pin['source_inventory'] or member.name in seen:
                raise ValueError('packet signed source inventory refused')
            if hashlib.file_digest(tar.extractfile(member), 'sha256').hexdigest() != pin['source_inventory'][member.name]:
                raise ValueError('packet signed source bytes mismatch')
            seen.add(member.name)
    if seen != set(pin['source_inventory']):
        raise ValueError('packet signed source missing')
    # Signed clean HEAD admission is checked by catalog-builder.host_binding.
    # This offline check cannot infer human review; invoke only AFTER exact PR merge.
    return pin


def execute(guest, artifact, pin):
    validate(pin, artifact)
    status, _, err = guest.command('set -eu\nset -C\numask 077\ntest ! -L ' + GUEST + '\ntest ! -e ' + GUEST + '\ncat > ' + GUEST + '\nchmod 0555 ' + GUEST, data=artifact.read_bytes(), seconds=120)
    if status != 0 or err:
        raise ValueError('packet upload failed')
    status, out, err = guest.command('sha256 -q ' + GUEST)
    if status != 0 or err or out != (pin['artifact']['sha256'] + '\n').encode():
        raise ValueError('packet staged binary mismatch')
    # SSH root login can carry supplementary login groups. Select the exact
    # existing measurement profile before exec; never relax the kernel guard.
    # chroot / retains this filesystem root, not a claimed confinement boundary.
    command = ('exec /usr/sbin/chroot -u 0 -g 0 -G 0 / '
               '/usr/bin/env -i -C / PATH=/usr/bin:/bin LANG=C LC_ALL=C ' + GUEST + ' ' + ' '.join(ARGS))
    status, out, err = guest.command(command, seconds=30)
    if status != 0 or err or out != OUTPUT:
        raise ValueError('packet measurement output refused')
    validate(pin, artifact)
    return {'scope': 'single-process root packet primitives only', 'cases': ['ABI', 'LIMITS', 'TRUNCATION', 'EMPTY_EOF', 'RIGHTS', 'CANCEL'],
            'stdout_sha256': hashlib.sha256(out).hexdigest(), 'artifact_sha256': pin['artifact']['sha256'],
            'local_measurement_pass': True, 'native_catalog': False, 'installed_tool_admission': None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--toolchain-archive', type=Path, required=True)
    args = parser.parse_args()
    result = build(args.output.resolve(), args.toolchain_archive)
    print(json.dumps({'artifact': result['artifact'], 'native_executed': False}))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build/pin the opt-in FD exec probe; execution requires reviewed same-lease upkeep."""
import argparse
import hashlib
import importlib.util
import io
import json
import re
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = 'docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json'
PLAN = 'docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-plan-v1.md'
RUNTIME_RECEIPT = 'docs/milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json'
NAME = 'catalog-native-fd-measurement-freebsd-amd64.test'
GUEST = '/var/tmp/aervium-catalog-preparation/' + NAME
ARGS = ['-test.run=^TestNativeFDMeasurement$', '-test.timeout=25s', '--', 'aervium-native-fd-measurement-v1']
OUTPUT = b'{"cases":["SELF_TABLE","STDIO_EXEC","FD3_ADOPT","WORKER_NO_LEAK","CONCURRENT_EXEC","EXTRA_REJECT"],"kind":"fd_exec_primitives","version":1}\nPASS\n'
BUILD = ['test', '-c', '-trimpath', '-buildvcs=false', '-ldflags=-buildid=', './internal/catalogprocess']
BUILD_ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'GOOS': 'freebsd', 'GOARCH': 'amd64',
             'GOAMD64': 'v1', 'CGO_ENABLED': '0', 'GOTOOLCHAIN': 'local', 'GOENV': 'off', 'GOWORK': 'off',
             'GOFLAGS': '-mod=readonly -buildvcs=false', 'GOPROXY': 'off', 'GOSUMDB': 'off', 'GOMAXPROCS': '4'}
FIXED = ('internal/catalogprocess/fd_table.go', 'internal/catalogprocess/fd_table_freebsd_amd64.go',
         'internal/catalogprocess/fd_table_unsupported.go', 'internal/catalogprocess/fd_table_test.go',
         'internal/catalogprocess/fd_table_unsupported_test.go', 'internal/catalogprocess/fd_measurement_gate_test.go',
         'internal/catalogprocess/fd_measurement_exec_test.go', 'internal/catalogprocess/fd_measurement_freebsd_amd64_test.go',
         'tools/catalog-role-observer.py', '.go-version', 'go.mod', 'LICENSE', 'tools/go-artifacts.json', 'tools/fd-measurement.py',
         'tools/packet-measurement.py', 'tools/catalog-builder.py', 'tools/catalog-campaign.py', 'tools/tests/test_catalog_campaign.py', 'tools/tests/test_fd_measurement.py',
         'tools/local-bsd.py', 'tools/native-evidence.py', 'tools/local-bsd-images.json', PLAN, RUNTIME_RECEIPT,
         'docs/engineering/native-builder-upkeep-v1.md',
         'docs/milestones/M2-bootstrap-control-plane/catalog-fd-measurement-test-design-v1.md')
CAP = 32 << 20


def helpers():
    spec = importlib.util.spec_from_file_location('fd_source_build_helpers', ROOT / 'tools/packet-measurement.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


H = helpers()  # Existing bounded source/archive/compiler primitives; no guest calls.
digest, regular, source = H.digest, H.regular, H.source


def archive_matches(raw, sources):
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for member in tar:
            if member.isdir():
                continue
            if not member.isfile() or member.name not in sources or member.name in seen:
                raise ValueError('FD signed source inventory refused')
            if hashlib.file_digest(tar.extractfile(member), 'sha256').hexdigest() != sources[member.name]:
                raise ValueError('FD signed source bytes mismatch')
            seen.add(member.name)
    if seen != set(sources):
        raise ValueError('FD signed source missing')


def build(output, archive):
    output.mkdir(mode=0o700)  # exclusive evidence, no overwrite/resume
    def git(*args):
        return subprocess.check_output(['git', '-C', str(ROOT), *args])
    if git('status', '--porcelain'):
        raise ValueError('FD source candidate must be committed and clean')
    head = git('rev-parse', 'HEAD').decode().strip()
    git('verify-commit', head)
    tc = H.toolchain(archive)  # authenticate ALL compiler archive bytes before execution
    # No ambient GOEXPERIMENT/GOROOT/GOFLAGS or executable search inheritance.
    # Cache/temp/GOPATH are exclusive output children; GOROOT is verified above.
    temporary = output / 'go-tmp'; temporary.mkdir(mode=0o700)
    env = dict(BUILD_ENV, GOROOT=str((ROOT / '.tools/go').resolve()),
               GOCACHE=str(output / 'go-cache'), GOMODCACHE=str(ROOT / '.tools/go-mod-cache'),
               GOPATH=str(output / 'go-path'), GOTMPDIR=str(temporary), TMPDIR=str(temporary))
    def invoke(args):
        return subprocess.run([str(ROOT / '.tools/go/bin/go'), *args], cwd=ROOT, env=env,
                              check=True, capture_output=True, timeout=300).stdout
    if invoke(['version']).decode().strip() != 'go version go1.27.5 darwin/arm64':
        raise ValueError('FD compiler version mismatch')
    paths, generated = set(FIXED), {}
    for pkg in H.objects(invoke(['list', '-deps', '-test', '-json', './internal/catalogprocess'])):
        if pkg.get('Standard'):
            continue
        if pkg.get('Module', {}).get('Path') != 'github.com/gonz0w/aervium-core':
            raise ValueError('FD external module refused')
        for key in ('GoFiles', 'TestGoFiles', 'XTestGoFiles', 'EmbedFiles', 'TestEmbedFiles', 'SFiles', 'SysoFiles'):
            for name in pkg.get(key, []):
                p = (Path(pkg['Dir']) / name).resolve()
                if p.is_relative_to(ROOT.resolve()):
                    paths.add(p.relative_to(ROOT.resolve()).as_posix())
                elif (pkg['ImportPath'] == 'github.com/gonz0w/aervium-core/internal/catalogprocess.test'
                      and p.is_relative_to((output / 'go-cache').resolve()) and re.fullmatch('[0-9a-f]{64}-d', p.name)):
                    generated['testmain_sha256'] = digest(p)
                else:
                    raise ValueError('FD build source escaped')
    if len(paths) > 512 or sum(source(n).stat().st_size for n in paths) > 8 << 20:
        raise ValueError('FD source inventory cap')
    sources = {n: digest(source(n)) for n in sorted(paths)}
    archive_matches(git('archive', '--format=tar', head, *sorted(sources)), sources)
    artifact = output / NAME
    invoke([*BUILD, '-o', str(artifact)])
    regular(artifact, CAP)
    if (any(digest(source(n)) != h for n, h in sources.items()) or H.toolchain(archive) != tc
            or git('rev-parse', 'HEAD').decode().strip() != head or git('status', '--porcelain')):
        raise ValueError('FD inputs changed while building')
    result = {'schema': 'aervium-native-fd-measurement-v1', 'source_commit': head, 'source_inventory': sources,
              'toolchain': tc, 'generated': generated, 'build_argv': BUILD, 'build_environment': BUILD_ENV,
              'target': 'freebsd/amd64', 'cgo_enabled': False,
              'artifact': {'name': NAME, 'bytes': artifact.stat().st_size, 'sha256': digest(artifact)},
              'guest_argv': [GUEST, *ARGS], 'expected_stdout_sha256': hashlib.sha256(OUTPUT).hexdigest(),
              'native_executed': False, 'native_result': None, 'installed_tool_admission': None}
    validate(result, artifact)
    (output / 'candidate.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def validate(pin, artifact):
    keys = {'schema', 'source_commit', 'source_inventory', 'toolchain', 'generated', 'build_argv', 'build_environment', 'target', 'cgo_enabled',
            'artifact', 'guest_argv', 'expected_stdout_sha256', 'native_executed', 'native_result', 'installed_tool_admission'}
    if (set(pin) != keys or pin['schema'] != 'aervium-native-fd-measurement-v1'
            or not re.fullmatch('[0-9a-f]{40}', pin['source_commit']) or pin['target'] != 'freebsd/amd64'
            or pin['cgo_enabled'] is not False or pin['build_argv'] != BUILD or pin['build_environment'] != BUILD_ENV
            or pin['guest_argv'] != [GUEST, *ARGS]
            or pin['expected_stdout_sha256'] != hashlib.sha256(OUTPUT).hexdigest()
            or pin['native_executed'] is not False or pin['native_result'] is not None or pin['installed_tool_admission'] is not None):
        raise ValueError('FD candidate profile refused')
    tc, g = pin['toolchain'], pin['generated']
    expected = json.loads((ROOT / 'tools/go-artifacts.json').read_text())['artifacts']['darwin_arm64']['sha256']
    if (set(tc) != {'version', 'host', 'archive_sha256', 'verified_files', 'tree_sha256', 'go_sha256'}
            or tc['version'] != 'go1.27.5' or tc['host'] != 'darwin/arm64' or tc['archive_sha256'] != expected
            or type(tc['verified_files']) is not int or tc['verified_files'] < 1
            or not all(re.fullmatch('[0-9a-f]{64}', tc[n]) for n in ('tree_sha256', 'go_sha256'))
            or set(g) != {'testmain_sha256'} or not re.fullmatch('[0-9a-f]{64}', g['testmain_sha256'])):
        raise ValueError('FD compiler/testmain profile refused')
    r = pin['artifact']
    if (set(r) != {'name', 'bytes', 'sha256'} or r['name'] != NAME or type(r['bytes']) is not int
            or not 0 < r['bytes'] <= CAP or not re.fullmatch('[0-9a-f]{64}', r['sha256'])):
        raise ValueError('FD artifact profile refused')
    regular(artifact, CAP)
    if artifact.stat().st_size != r['bytes'] or digest(artifact) != r['sha256']:
        raise ValueError('FD artifact mismatch')
    sources = pin['source_inventory']
    if not isinstance(sources, dict) or not set(FIXED) <= set(sources) or not 1 <= len(sources) <= 512:
        raise ValueError('FD source inventory refused')
    if sum(source(n).stat().st_size for n in sources) > 8 << 20:
        raise ValueError('FD source bytes cap')
    for n, sha in sources.items():
        if not re.fullmatch('[0-9a-f]{64}', sha) or digest(source(n)) != sha:
            raise ValueError('FD source mismatch')
    return pin


def load(artifact, custody, signers):
    source(PIN)
    raw = (ROOT / PIN).read_bytes()
    if len(raw) > 1 << 20:
        raise ValueError('FD pin cap')
    pin = validate(json.loads(raw), artifact)
    custody.run(['git', '-c', 'gpg.ssh.allowedSignersFile=' + str(signers), '-C', str(ROOT), 'verify-commit', pin['source_commit']])
    custody.run(['git', '-C', str(ROOT), 'merge-base', '--is-ancestor', pin['source_commit'], 'HEAD'])
    raw = custody.run(['git', '-C', str(ROOT), 'archive', '--format=tar', pin['source_commit'], *sorted(pin['source_inventory'])])[1]
    archive_matches(raw, pin['source_inventory'])
    return pin  # clean signed final HEAD checked by host_binding; human review is separate


def require_platform(versions):
    if versions != ['15.1-RELEASE-p8'] * 3 + ['FreeBSD:15:amd64']:
        raise ValueError('FD platform mismatch')


def execute(guest, artifact, pin):
    validate(pin, artifact)
    status, _, err = guest.command('set -eu\nset -C\numask 077\ntest ! -L ' + GUEST + '\ntest ! -e ' + GUEST + '\ncat > ' + GUEST + '\nchmod 0555 ' + GUEST, data=artifact.read_bytes(), seconds=120)
    if status != 0 or err:
        raise ValueError('FD upload refused')
    status, out, err = guest.command('sha256 -q ' + GUEST)
    if status != 0 or err or out != (pin['artifact']['sha256'] + '\n').encode():
        raise ValueError('FD staged binary mismatch')
    command = 'exec /usr/sbin/chroot -u 0 -g 0 -G 0 / /usr/bin/env -i -C / PATH=/usr/bin:/bin LANG=C LC_ALL=C ' + GUEST + ' ' + ' '.join(ARGS)
    status, out, err = guest.command(command, seconds=30)
    if status != 0 or err or out != OUTPUT:
        raise ValueError('FD measurement output refused')
    validate(pin, artifact)
    return {'scope': 'root self-test descriptor/stdio/exec primitives only',
            'cases': ['SELF_TABLE', 'STDIO_EXEC', 'FD3_ADOPT', 'WORKER_NO_LEAK', 'CONCURRENT_EXEC', 'EXTRA_REJECT'],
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

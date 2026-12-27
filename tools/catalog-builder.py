#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Explicit disposable catalog preparation; never invokes product/anyvm tests.

BU01–BU10. Raw responses remain in a new owner-only directory. No catalog helper,
cluster or product credential is created. Success is published only after joins.
"""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import math
import os
import platform
import re
import resource
import selectors
import shlex
import shutil
import site
import signal
import socket
import subprocess
import sys
import tarfile
import threading
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 8 << 20
PACKAGES = 4096
EDGES = 32768
FIELD = 256
SECONDS = 7200
WORK_SECONDS = 6900
CLEANUP_SECONDS = 270
FILE_BYTES = 4 << 30
DATABASE = 64 << 20  # Artifact bytes are streamed; command/diagnostic response stays 8 MiB.
RUNTIME = ('icu', 'libedit', 'postgresql18-client', 'postgresql18-server')
HISTORICAL_RUNTIME_RECEIPT = 'docs/milestones/M2-bootstrap-control-plane/dependency-native-receipt-2026-10-10.json'
GUEST = '/var/tmp/aervium-catalog-preparation'
LIVE = set()  # Strong custody survives a dropped caller while work/joins are pending.
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9+_.-]*\Z')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9+_.,~:-]*\Z')
ORIGIN = re.compile(r'[A-Za-z0-9+_.-]+/[A-Za-z0-9+_.-]+\Z')


class Refusal(ValueError):
    """Fixed diagnostics only; never propagate raw command/output arguments."""


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def document(path, limit=LIMIT):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise Refusal('invalid input document')
    return json.loads(path.read_bytes())


def manifest(raw):
    """Bound JSON structure before decode; duplicate keys cannot overwrite fields."""
    if not isinstance(raw, bytes) or len(raw) > LIMIT:
        raise Refusal('manifest size limit')
    depth, containers, separators, string_bytes = 0, 0, 0, 0
    quoted, escaped = False, False
    for byte in raw:
        if quoted:
            string_bytes += 1
            if string_bytes > 1 << 20:
                raise Refusal('manifest string limit')
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted, string_bytes = True, 0
        elif byte in (91, 123):
            depth += 1; containers += 1
            if depth > 32 or containers > EDGES:
                raise Refusal('manifest structure limit')
        elif byte in (93, 125):
            depth -= 1
            if depth < 0:
                raise Refusal('manifest structure mismatch')
        elif byte in (44, 58):
            separators += 1
            if separators > 131072:
                raise Refusal('manifest token limit')
    if depth or quoted:
        raise Refusal('truncated manifest')
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise Refusal('duplicate manifest key')
            result[key] = value
        return result
    def constant(_):
        raise Refusal('invalid manifest constant')
    result = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    # pkg info --raw-format json-compact emits an array even for one fixed name.
    if isinstance(result, list) and len(result) == 1:
        result = result[0]
    if not isinstance(result, dict):
        raise Refusal('invalid manifest shape')
    return result


def field(value, pattern):
    if not isinstance(value, str) or len(value) > FIELD or not pattern.fullmatch(value):
        raise Refusal('invalid package identity')
    return value


def rows(raw, width, maximum):
    if not isinstance(raw, bytes) or len(raw) > LIMIT or not raw or not raw.endswith(b'\n'):
        raise Refusal('incomplete inventory')
    if raw.count(b'\n') > maximum or any(c < 32 and c not in (9, 10) or c == 127 for c in raw):
        raise Refusal('invalid inventory bytes')
    lines = raw.decode('ascii').splitlines()
    if len(lines) > maximum or any(not line or len(line.split('\t')) != width for line in lines):
        raise Refusal('invalid inventory shape')
    return [line.split('\t') for line in lines]


def inventory(raw, forward, reverse):
    packages = {}
    for name, version, origin, automatic in rows(raw, 4, PACKAGES):
        field(name, NAME); field(version, VERSION); field(origin, ORIGIN)
        if name in packages or automatic not in ('0', '1'):
            raise Refusal('ambiguous inventory')
        if name.startswith('FreeBSD-') != origin.startswith('base/'):
            raise Refusal('ambiguous base identity')
        packages[name] = {'version': version, 'origin': origin, 'automatic': automatic == '1', 'deps': []}
    def edges(data, backwards=False):
        seen, represented, empty = set(), set(), set()
        for owner, other, version, origin in rows(data, 4, EDGES + PACKAGES):
            field(owner, NAME)
            if owner not in packages:
                raise Refusal('unknown dependency owner')
            represented.add(owner)
            if (other, version, origin) == ('', '', ''):
                if owner in empty:
                    raise Refusal('duplicate empty dependency row')
                empty.add(owner)
                continue
            field(other, NAME); field(version, VERSION); field(origin, ORIGIN)
            if owner not in packages or other not in packages or (owner, other) in seen:
                raise Refusal('invalid dependency edge')
            if packages[other]['version'] != version or packages[other]['origin'] != origin:
                raise Refusal('dependency identity mismatch')
            seen.add((owner, other))
            if len(seen) > EDGES:
                raise Refusal('too many dependency edges')
        if represented != packages.keys() or empty & {owner for owner, _ in seen}:
            raise Refusal('incomplete or mixed dependency inventory')
        return {(b, a) for a, b in seen} if backwards else seen
    dependencies = edges(forward)
    if dependencies != edges(reverse, True):
        raise Refusal('forward reverse disagreement')
    for owner, other in sorted(dependencies):
        packages[owner]['deps'].append(other)
    return packages


def runtime_receipt(mode):
    path = fd_module().RUNTIME_RECEIPT if mode == 'measure-fd' else HISTORICAL_RUNTIME_RECEIPT
    return document(ROOT / path)


def expected_runtime(receipt=None):
    if receipt is None:
        receipt = runtime_receipt('prepare')
    records = {p['name']: p for p in receipt['runtime_packages']}
    if set(records) != set(RUNTIME):
        raise Refusal('invalid admitted runtime')
    result = {}
    for name, record in records.items():
        archives = [a for a in receipt['package_archive_hashes']
                    if a['name'].startswith(name + '-' + record['version'])]
        if len(archives) != 1:
            raise Refusal('ambiguous admitted archive')
        result[name] = {**record, 'archive': archives[0], 'filename': name + '-' + record['version'] + '.pkg'}
    return result


def plan(packages, expected):
    if packages.get('pkg', {}).get('origin') != 'ports-mgmt/pkg':
        raise Refusal('missing package manager')
    keep = {n for n, p in packages.items() if p['origin'].startswith('base/')} | {'pkg'} | set(expected)
    for name in keep & packages.keys():
        p = packages[name]
        if set(p['deps']) - keep:
            raise Refusal('protected closure requires another port')
        if name in expected:
            e = expected[name]
            if (p['version'], p['origin'], p['deps']) != (e['version'], e['origin'], sorted(e.get('deps', {}))):
                raise Refusal('existing runtime differs from admission')
    return sorted(packages.keys() - keep)


def removal(raw, packages, requested):
    if len(raw) > LIMIT:
        raise Refusal('removal output too large')
    lines = raw.decode('ascii').splitlines()
    if lines.count('Installed packages to be REMOVED:') != 1:
        raise Refusal('missing removal section')
    observed, totals = set(), []
    for line in lines:
        if not line.strip() or line == 'Installed packages to be REMOVED:':
            continue
        match = re.fullmatch(r'\s+([A-Za-z0-9][A-Za-z0-9+_.-]*): ([A-Za-z0-9][A-Za-z0-9+_.,~:-]*)', line)
        if match:
            name, version = match.groups()
            if name in observed or name not in packages or packages[name]['version'] != version:
                raise Refusal('unknown removal identity')
            observed.add(name)
        else:
            count = re.fullmatch(r'The following ([0-9]+) package\(s\) will be affected \(of [0-9]+ checked\):', line)
            count = count or re.fullmatch(r'Deinstallation has been requested for the following ([0-9]+) packages \(of [0-9]+ packages in the universe\):', line)
            count = count or re.fullmatch(r'Number of packages to be removed: ([0-9]+)', line)
            if count:
                totals.append(int(count[1]))
            elif not (re.fullmatch(r'The operation will free [0-9.]+ [A-Za-z]+\.', line)
                      or line == 'Checking integrity... done (0 conflicting)'):
                raise Refusal('unrecognized package plan output')
    if observed != set(requested) or totals != [len(observed), len(observed)]:
        raise Refusal('removal plan disagreement')
    return sorted(observed)


def after_removal(before, after, removed):
    if set(after) != set(before) - set(removed) or any(after[n] != before[n] for n in after):
        raise Refusal('unplanned package mutation')


def final_inventory(before, after, expected):
    if set(after) != {n for n, p in before.items() if p['origin'].startswith('base/')} | {'pkg'} | set(expected):
        raise Refusal('unexpected final package set')
    for name, p in after.items():
        if name in expected:
            e = expected[name]
            if (p['version'], p['origin'], p['deps']) != (e['version'], e['origin'], sorted(e.get('deps', {}))):
                raise Refusal('final runtime mismatch')
        elif p['origin'] != before[name]['origin'] or p['deps'] != before[name]['deps'] or (name == 'pkg' and p != before[name]):
            raise Refusal('unplanned retained package mutation')


def database_artifact(wire, sha, size):
    if len(wire) > LIMIT or type(size) is not int or not 0 < size <= DATABASE:
        raise Refusal('audit artifact budget')
    count, observed = 0, hashlib.sha256()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(wire)) as compressed:
            while block := compressed.read(65536):
                count += len(block)
                if count > size or count > DATABASE:
                    raise Refusal('audit artifact expansion budget')
                observed.update(block)
    except (OSError, EOFError, zlib.error):
        raise Refusal('invalid compressed audit artifact') from None
    if count != size or observed.hexdigest() != sha:
        raise Refusal('audit artifact digest mismatch')
    return {'bytes': count, 'sha256': sha, 'compressed_bytes': len(wire),
            'compressed_sha256': hashlib.sha256(wire).hexdigest()}


def library_paths(raw, binaries):
    paths, headers = set(), set()
    current, vdso = None, set()
    for line in raw.decode('ascii').splitlines():
        if line in {p + ':' for p in binaries}:
            if line[:-1] in headers:
                raise Refusal('duplicate library binary header')
            headers.add(line[:-1])
            current = line[:-1]
            continue
        if re.fullmatch(r'\s+\[vdso\] \(0x[0-9a-f]+\)', line):
            if current is None or current in vdso:
                raise Refusal('ambiguous kernel mapping')
            vdso.add(current)
            continue  # Kernel mapping, never a pathname or package-file authority.
        match = re.fullmatch(r'\s+[A-Za-z0-9+_.-]+ => (/[A-Za-z0-9+_./-]+) \(0x[0-9a-f]+\)', line)
        if not match:
            raise Refusal('unresolved library trace')
        path = match[1]
        if '..' in Path(path).parts or not path.startswith(('/lib/', '/libexec/', '/usr/lib/', '/usr/local/lib/')):
            raise Refusal('unexpected library path')
        paths.add(path)
    if headers != set(binaries) or vdso not in (set(), set(binaries)) or not paths or len(paths) > 128:
        raise Refusal('incomplete library trace')
    return sorted(paths)


def library_inventory(raw, paths, packages):
    allowed = {n + '-' + p['version'] for n, p in packages.items()
               if n in RUNTIME or p['origin'].startswith('base/')}
    observed = {}
    for requested, canonical, sha, owner in rows(raw, 4, 128):
        if requested not in paths or requested in observed or '..' in Path(canonical).parts:
            raise Refusal('ambiguous library observation')
        if not re.fullmatch(r'/(?:lib|libexec|usr/lib|usr/local/lib)/[A-Za-z0-9+_./-]+', canonical) or not re.fullmatch('[0-9a-f]{64}', sha) or owner not in allowed:
            raise Refusal('unowned or unexpected library')
        observed[requested] = {'canonical': canonical, 'sha256': sha, 'owner': owner}
    if set(observed) != set(paths):
        raise Refusal('incomplete library inventory')
    return observed


def base_repository(raw):
    blocks = re.findall(r'(?ms)^\s*FreeBSD-base: \{(.*?)^\s*\}', raw.decode('ascii'))
    if len(blocks) != 1:
        raise Refusal('ambiguous base repository')
    pairs = re.findall(r'^\s*([a-z_]+)\s*:\s*(.*?)\s*$', blocks[0], re.M)
    fields = {k: v.rstrip(',') for k, v in pairs}
    if len(fields) != len(pairs):
        raise Refusal('duplicate base repository field')
    if (fields.get('url') != '"pkg+https://pkg.FreeBSD.org/FreeBSD:15:amd64/base_release_1"'
            or fields.get('enabled') != 'yes'
            or fields.get('signature_type') != '"FINGERPRINTS"'
            or fields.get('fingerprints') != '"/usr/share/keys/pkgbase-15"'):
        raise Refusal('unreviewed base repository trust')
    return hashlib.sha256(raw).hexdigest()


def residue_script(roots=('/usr/local/bin', '/usr/local/sbin', '/usr/local/lib', '/usr/local/libexec')):
    return ('set -eu\nfor directory in ' + shlex.join(roots) + '; do\n'
            'if test -e "$directory" || test -L "$directory"; then\n'
            'test ! -L "$directory"\ntest -d "$directory"\n'
            'find "$directory" -iname "*python*" -o -iname "pip" -o -iname "pip[0-9]*"\n'
            'fi\ndone\n')


def environment(work):
    result = {'PATH': '/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(work),
            'LC_ALL': 'C', 'LANG': 'C', 'TMPDIR': str(work)}
    if 'AERVIUM_CATALOG_OUTER' in os.environ:
        result['AERVIUM_CATALOG_OUTER'] = os.environ['AERVIUM_CATALOG_OUTER']
    return result


class Custody:
    """Owned process handles, independent overall deadline, joined bounded I/O."""
    def __init__(self, work, seconds=SECONDS, limit=LIMIT):
        self.work, self.limit = work, limit
        self.deadline = time.monotonic() + seconds
        self.cleanup_deadline = self.deadline + min(15, seconds)
        self.shared_session = False
        if 'AERVIUM_CATALOG_OUTER' in os.environ:
            context = json.loads(os.environ['AERVIUM_CATALOG_OUTER'])
            if (set(context) != {'origin', 'work_end', 'cleanup_end', 'hard_end'} or
                    any(type(v) not in (int, float) for v in context.values()) or
                    not 0 <= context['origin'] <= time.monotonic() < context['work_end'] or
                    context['work_end'] != context['origin'] + WORK_SECONDS or
                    context['cleanup_end'] != context['origin'] + WORK_SECONDS + CLEANUP_SECONDS or
                    context['hard_end'] != context['origin'] + SECONDS):
                raise Refusal('outer deadline binding refused')
            self.deadline, self.cleanup_deadline = context['work_end'], context['cleanup_end']
            self.shared_session = True
        self.lock = threading.RLock()
        self.children, self.pending, self.terminal, self.uncertain = [], 0, False, False
        self.aborted = False
        self.records = []
        LIVE.add(self)
        self.timer = threading.Timer(max(0, self.deadline-time.monotonic()), self.expire)
        self.timer.daemon = True
        self.timer.start()

    def expire(self, abort=True):
        with self.lock:
            self.terminal = True
            self.aborted = self.aborted or abort
            children = list(self.children)
        for process in children:
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    self.uncertain = True

    def start(self, argv, **kwargs):
        with self.lock:
            if self.terminal or time.monotonic() >= self.deadline or len(self.children) >= 128:
                raise Refusal('terminal preparation')
            self.pending += 1
        try:
            process = subprocess.Popen(argv, env=environment(self.work), cwd=self.work,
                                       start_new_session=not self.shared_session, **kwargs)
        except BaseException:
            with self.lock:
                self.pending -= 1
                self.terminal = True
            raise
        with self.lock:
            self.children.append(process)
            self.pending -= 1
            expired = self.terminal
        if expired:
            process.kill()
            raise Refusal('expired start')
        return process

    def run(self, argv, data=b'', seconds=120, allowed=(0,), *, deadline=None, stdin_deadline=None):
        # Fixed collection captures its wall BEFORE launch. Optional absolute
        # bounds only tighten this original lease and this operation's ceiling.
        began = time.monotonic()
        end = min(self.deadline, began + seconds)
        for bound in (deadline, stdin_deadline):
            if bound is not None and (type(bound) not in (int, float) or
                                      not math.isfinite(bound) or not began < bound <= end):
                raise Refusal('command original deadline refused')
        if deadline is not None:
            end = deadline
        if stdin_deadline is not None and stdin_deadline > end:
            raise Refusal('command input deadline refused')
        process = self.start(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr, offset = bytearray(), bytearray(), 0
        streams = (process.stdin, process.stdout, process.stderr)
        complete = False
        try:
            with selectors.DefaultSelector() as selector:
                for stream in streams:
                    os.set_blocking(stream.fileno(), False)
                if data:
                    selector.register(process.stdin, selectors.EVENT_WRITE, None)
                else:
                    process.stdin.close()
                    if stdin_deadline is not None and time.monotonic() >= stdin_deadline:
                        raise Refusal('command input deadline')
                selector.register(process.stdout, selectors.EVENT_READ, stdout)
                selector.register(process.stderr, selectors.EVENT_READ, stderr)
                while selector.get_map():
                    if self.terminal or time.monotonic() >= end:
                        raise Refusal('command deadline')
                    if stdin_deadline is not None and not process.stdin.closed and time.monotonic() >= stdin_deadline:
                        raise Refusal('command input deadline')
                    for key, _ in selector.select(min(.05, max(0, end - time.monotonic()))):
                        if self.terminal or time.monotonic() >= end:
                            raise Refusal('command deadline')
                        if key.fileobj is process.stdin:
                            if stdin_deadline is not None and time.monotonic() >= stdin_deadline:
                                raise Refusal('command input deadline')
                            offset += os.write(key.fd, data[offset:offset + 65536])
                            if offset == len(data):
                                selector.unregister(process.stdin)
                                process.stdin.close()
                                if stdin_deadline is not None and time.monotonic() >= stdin_deadline:
                                    raise Refusal('command input deadline')
                        else:
                            block = os.read(key.fd, 65536)
                            if not block:
                                selector.unregister(key.fileobj)
                                key.fileobj.close()
                            elif len(stdout) + len(stderr) + len(block) > self.limit:
                                raise Refusal('command output limit')
                            else:
                                key.data.extend(block)
                status = process.wait(timeout=max(.001, end - time.monotonic()))
                complete = True
        except BaseException:
            self.expire()
            try:
                process.wait(timeout=max(0, min(15, self.cleanup_deadline-time.monotonic())))
            except subprocess.TimeoutExpired:
                self.uncertain = True
            # Forced local closure is never confused with naturally joined pipes.
            self.uncertain = True
            raise
        finally:
            for stream in streams:
                if not stream.closed:
                    stream.close()
            number = len(self.records)
            record = {'index': number, 'joined': complete, 'exit': process.returncode,
                      'stdout_sha256': hashlib.sha256(stdout).hexdigest(),
                      'stderr_sha256': hashlib.sha256(stderr).hexdigest(),
                      'stdout_bytes': len(stdout), 'stderr_bytes': len(stderr)}
            self.records.append(record)
            (self.work / f'{number:03}.stdout').write_bytes(stdout)
            (self.work / f'{number:03}.stderr').write_bytes(stderr)
        if self.terminal or time.monotonic() >= end or status not in allowed:
            self.terminal = True
            raise Refusal('command rejected')
        return status, bytes(stdout), bytes(stderr)

    def close(self):
        self.expire(abort=False)
        for process in self.children:
            try:
                process.wait(timeout=max(0, min(15, self.cleanup_deadline-time.monotonic())))
            except subprocess.TimeoutExpired:
                self.uncertain = True
        self.timer.cancel()
        self.timer.join(timeout=max(0, min(2, self.cleanup_deadline-time.monotonic())))
        joined = not self.pending and not self.timer.is_alive() and all(p.poll() is not None for p in self.children)
        if joined and not self.uncertain:
            LIVE.discard(self)
            return True
        return False


class Guest:
    def __init__(self, custody, config):
        self.custody, self.config = custody, config

    def command(self, script, data=None, seconds=120, allowed=(0,)):
        # Fixed environment; script text is owned source, never guest response text.
        prefix = 'env -i PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin LC_ALL=C PAGER=cat '
        cmd = prefix + 'sh -s' if data is None else prefix + shlex.join(['sh', '-c', script])
        return self.custody.run(['ssh', '-F', str(self.config), '-o', 'BatchMode=yes',
                                 '-o', 'ConnectTimeout=5', 'freebsd', cmd],
                                data=script.encode() if data is None else data,
                                seconds=seconds, allowed=allowed)

    def inventory(self):
        values = []
        for fmt in ('%n\t%v\t%o\t%a', '%n\t%dn\t%dv\t%do', '%n\t%rn\t%rv\t%ro'):
            values.append(self.command('set -eu\npkg query -a ' + shlex.quote(fmt))[1])
        return inventory(*values)

    def audit(self, final=False, *, collection=False):
        if collection and not final:
            raise Refusal('collection requires final clean audit')
        database = GUEST + ('/collection-vuln.xml' if collection else '/final-vuln.xml' if final else '/before-vuln.xml')
        script = ('umask 077\ntest ! -e ' + database + ' || exit 2\npkg audit -F -f ' + database + '\nr=$?\n'
                  'test -s ' + database + ' || exit 2\n'
                  'sha256 -q ' + database + '\nstat -f %z ' + database + '\ndate -u +%Y-%m-%dT%H:%M:%SZ\nexit "$r"\n')
        status, out, err = self.command(script, seconds=300, allowed=(0,) if final else (0, 1))
        lines = out.decode('ascii').splitlines()
        if len(lines) < 3 or not re.fullmatch('[0-9a-f]{64}', lines[-3]) or not re.fullmatch('[0-9]{1,9}', lines[-2]) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', lines[-1]):
            raise Refusal('missing audit database provenance')
        clean = out[:-len(('\n'.join(lines[-3:]) + '\n').encode())]
        counts = re.findall(rb'(?m)^([0-9]+) problem\(s\) in ([0-9]+) (?:installed )?package\(s\) found\.$', clean)
        if len(counts) != 1 or (status == 0) != (counts[0] == (b'0', b'0')):
            raise Refusal('audit status report disagreement')
        if final and status != 0:
            raise Refusal('final audit is not zero findings')
        artifact = database_artifact(self.command('gzip -cn ' + database)[1], lines[-3], int(lines[-2]))
        return {'exit': status, 'report_sha256': hashlib.sha256(out + err).hexdigest(),
                'vuxml_sha256': lines[-3], 'fetched_at': lines[-1], 'clean': status == 0, 'artifact': artifact}


def fixed_module():
    spec = importlib.util.spec_from_file_location('catalog_local_bsd', ROOT / 'tools/local-bsd.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_file(path, expected, readonly=False):
    if path.is_symlink() or not path.is_file() or digest(path) != expected:
        raise Refusal('input digest mismatch')
    if readonly and path.stat().st_mode & 0o222:
        raise Refusal('writable baseline')


def archives(directory, expected):
    result = {}
    for name, e in expected.items():
        path = directory / e['filename']
        verify_file(path, e['archive']['sha256'])
        if path.stat().st_size != e['archive']['bytes']:
            raise Refusal('archive size mismatch')
        result[name] = path
    return result


def host_binding(custody, signers):
    head = custody.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'])[1].decode().strip()
    if not re.fullmatch('[0-9a-f]{40}', head):
        raise Refusal('invalid candidate')
    if signers.is_symlink() or not signers.is_file() or signers.stat().st_uid != os.getuid() or signers.stat().st_mode & 0o022:
        raise Refusal('invalid owner signer authority')
    custody.run(['git', '-c', 'gpg.ssh.allowedSignersFile=' + str(signers), '-C', str(ROOT), 'verify-commit', head])
    if custody.run(['git', '-C', str(ROOT), 'status', '--porcelain', '--untracked-files=no'])[1]:
        raise Refusal('dirty candidate')
    original = document(ROOT / 'docs/testing/python-tooling-review-2026-10-13.json')['local_runtime']
    if (platform.python_version(), platform.system(), platform.machine()) != ('3.14.7', 'Darwin', 'arm64'):
        raise Refusal('unreviewed host interpreter')
    if not sys.flags.isolated or sys.prefix == sys.base_prefix or site.ENABLE_USER_SITE or 'usercustomize' in sys.modules:
        raise Refusal('unreviewed interpreter site policy')
    cfg = (Path(sys.prefix) / 'pyvenv.cfg').read_text()
    if 'include-system-site-packages = false' not in cfg:
        raise Refusal('unreviewed interpreter site policy')
    if any(list(Path(p).glob('*.pth')) for p in site.getsitepackages()):
        raise Refusal('unreviewed site extension')
    customize = sys.modules.get('sitecustomize')
    if customize is not None:
        original_host = document(ROOT / 'docs/testing/python-tooling-review-2026-10-13.json')['bare_host_runtime']
        verify_file(Path(customize.__file__), original_host['startup_customization']['sha256'])
    executable = Path(sys._base_executable)
    verify_file(executable, original['base_executable_sha256'])
    framework = Path(sys.base_prefix) / 'Python'
    verify_file(framework, next(f['sha256'] for f in original['linked_framework_files'] if f['name'] == 'Python'))
    graph = document(ROOT / 'docs/testing/python-tooling-import-graph-2026-10-13.json', 4 << 20)
    for node in graph['nodes'].values():
        if node.get('sha256') and node.get('artifact', '').startswith('stdlib/'):
            verify_file(Path(sys.base_prefix) / 'lib/python3.14' / node['artifact'].removeprefix('stdlib/'), node['sha256'])
    return {'candidate': head, 'signer_authority_sha256': digest(signers), 'interpreter_sha256': digest(executable), 'framework_sha256': digest(framework),
            'sources': {n: digest(ROOT / n) for n in ('tools/catalog-builder.py', 'tools/catalog-campaign.py', 'tools/local-bsd.py',
                        'tools/native-evidence.py', 'tools/local-bsd-images.json',
                        'docs/engineering/native-builder-upkeep-v1.md')}}


def binding_unchanged(binding):
    if not isinstance(binding, dict) or not binding.get('sources'):
        return False
    try:
        return all(digest(ROOT / name) == sha for name, sha in binding['sources'].items())
    except (OSError, ValueError, TypeError):
        # Removed/unreadable inputs fail closed AFTER custody.close, while still
        # allowing failed private receipt/recovery evidence to be written.
        return False


def packet_module():
    spec = importlib.util.spec_from_file_location('catalog_packet_measurement', ROOT / 'tools/packet-measurement.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fd_module():
    spec = importlib.util.spec_from_file_location('catalog_fd_measurement', ROOT / 'tools/fd-measurement.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def collection_module():
    spec = importlib.util.spec_from_file_location('catalog_full_collection', ROOT / 'tools/catalog-collection.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prepare(args):
    os.umask(0o077)
    work = args.private_output
    work.mkdir(mode=0o700)  # Exclusive fresh directory; never overwrite old evidence.
    if work.is_symlink() or work.stat().st_mode & 0o077:
        raise Refusal('invalid private directory')
    custody = Custody(work)
    handlers = {}
    if threading.current_thread() is threading.main_thread():
        def interrupted(_signal, _frame):
            custody.expire()
        for number in (signal.SIGINT, signal.SIGTERM):
            handlers[number] = signal.signal(number, interrupted)
    result = {'schema': 'aervium-catalog-preparation-v1', 'passed': False, 'phase': 'inputs',
              'native_catalog': False, 'AWS_calls': False, 'installed_helper_admission': None,
              'guest_booted': False, 'package_mutation_started': False,
              'packet_measurement': None, 'fd_measurement': None, 'full_collection': None}
    image, bsd = None, None
    try:
        result['binding'] = host_binding(custody, args.allowed_signers)
        measurement = None
        collection = None
        measurement_key = 'packet_measurement'
        if getattr(args, 'mode', 'prepare') == 'measure-packet':
            measurement = packet_module()
            pin = measurement.load(args.measurement_artifact, custody)
        elif getattr(args, 'mode', 'prepare') == 'measure-fd':
            measurement = fd_module()
            pin = measurement.load(args.measurement_artifact, custody, args.allowed_signers)
            measurement_key = 'fd_measurement'
        elif getattr(args, 'mode', 'prepare') == 'collect-full':
            collection = collection_module()
            pin = collection.load(args.collection_artifacts, custody, args.allowed_signers)
            result['binding']['sources'].update(collection.source_inventory(pin))
            result['binding']['sources']['tools/catalog-collection.py'] = digest(ROOT / 'tools/catalog-collection.py')
        if measurement is not None:
            result['binding']['sources'].update(pin['source_inventory'])
            result['binding']['sources'][measurement.PIN] = digest(ROOT / measurement.PIN)
        admitted = runtime_receipt(getattr(args, 'mode', 'prepare'))
        expected = expected_runtime(admitted)
        files = archives(args.packages, expected)
        bsd = fixed_module()
        image = bsd.verify_image(args.images, 'FreeBSD')
        verify_file(image, bsd.PINS['freebsd']['qcow2_sha256'], readonly=True)
        result['baseline_sha256'] = digest(image)
        qemu = Path(shutil.which('qemu-system-x86_64', path=environment(work)['PATH']) or '')
        if not qemu.is_file():
            raise Refusal('missing QEMU')
        result['qemu'] = {'sha256': digest(qemu), 'version_sha256': hashlib.sha256(custody.run([str(qemu), '--version'])[1]).hexdigest()}
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        config = work / 'ssh_config'
        bootstrap = work / 'bootstrap.key'
        bootstrap.write_bytes((args.images / 'freebsd-15.1-host.id_rsa').read_bytes())
        bsd.ssh_config(config, 'FreeBSD', port, bootstrap, work)
        command = bsd.qemu_command(image, port, work)
        command[0] = str(qemu)
        command[command.index('-serial') + 1] = 'none'
        result['qemu']['argv'] = command  # Private receipt only; public evidence uses a digest/profile.
        process = custody.start(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        result['phase'] = 'boot'
        guest = Guest(custody, config)
        deadline = min(custody.deadline, time.monotonic() + 1200)
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise Refusal('QEMU exited before boot')
            status, out, _ = guest.command('uname -s; uname -m', seconds=15, allowed=(0, 255))
            if status == 0:
                if out != b'FreeBSD\namd64\n':
                    raise Refusal('wrong guest identity')
                break
            time.sleep(5)
        else:
            raise Refusal('boot deadline')
        key = work / 'rotated.key'
        result['guest_booted'] = True
        custody.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], seconds=30)
        guest.command('umask 077; mkdir -p /root/.ssh; cat > /root/.ssh/authorized_keys', data=key.with_suffix('.key.pub').read_bytes())
        bsd.ssh_config(config, 'FreeBSD', port, key, work)
        guest.command('true')
        bootstrap.unlink()
        result['rotated_private_SSH'] = True
        guest.command("set -eu\numask 077\ntest ! -e " + GUEST + "\nmkdir -m 700 " + GUEST + "\nprintf 'nameserver 192.168.122.3\\n' > /etc/resolv.conf\n")
        result['phase'] = 'before-inventory'
        before = guest.inventory()
        result['before_inventory_sha256'] = hashlib.sha256(json.dumps(before, sort_keys=True).encode()).hexdigest()
        provenance = guest.command('set -eu\nfreebsd-version -kru\npkg -v\nsha256 -q /usr/local/sbin/pkg\npkg -vv\nfind /etc/pkg /usr/local/etc/pkg/repos /usr/share/keys -type f -exec sha256 {} \\;\nfind /var/db/pkg -maxdepth 1 -name "*.sqlite" -exec sha256 {} \\;')[1]
        result['before_repository_provenance_sha256'] = base_repository(provenance)
        guest.command('pkg check -s -a', seconds=900)
        result['before_audit'] = guest.audit()
        removed = plan(before, expected)
        result['phase'] = 'removal-plan'
        if removed:
            dry = guest.command(shlex.join(['pkg', 'delete', '-n', '-y', '--', *removed]))[1]
            removal(dry, before, removed)
            # Compare again immediately before mutation; plan bytes cannot select argv.
            if guest.inventory() != before:
                raise Refusal('inventory changed before mutation')
            result['package_mutation_started'] = True
            guest.command(shlex.join(['pkg', 'delete', '-y', '--', *removed]), seconds=900)
        stripped = guest.inventory()
        after_removal(before, stripped, removed)
        result['removed_package_count'] = len(removed)
        result['removal_plan_sha256'] = hashlib.sha256(json.dumps(removed).encode()).hexdigest()
        result['phase'] = 'base-preparation'
        result['package_mutation_started'] = True
        boot = guest.command('/sbin/sysctl -n kern.boottime')[1]
        guest.command('set -eu\nmkdir -m 700 ' + GUEST + '/base-archives\npkg which -q /bin/sh\npkg -o PKG_CACHEDIR=' + GUEST + '/base-archives update -r FreeBSD-base\npkg -o PKG_CACHEDIR=' + GUEST + '/base-archives upgrade -y -r FreeBSD-base\nfind ' + GUEST + '/base-archives -type f -exec sha256 {} \\;', seconds=1800)
        guest.command('/sbin/shutdown -r now', allowed=(0, 255))
        deadline = min(custody.deadline, time.monotonic() + 1200)
        while time.monotonic() < deadline:
            status, out, _ = guest.command('/sbin/sysctl -n kern.boottime', seconds=15, allowed=(0, 255))
            if status == 0 and out != boot:
                break
            time.sleep(5)
        else:
            raise Refusal('reboot deadline')
        versions = guest.command('set -eu\nfreebsd-version -kru\npkg config ABI')[1].decode().splitlines()
        if len(versions) != 4 or len(set(versions[:3])) != 1 or not re.fullmatch(r'15\.1-RELEASE(?:-p[0-9]+)?', versions[0]) or versions[3] != 'FreeBSD:15:amd64':
            raise Refusal('kernel userland ABI mismatch')
        result['platform'] = versions
        if getattr(args, 'mode', 'prepare') == 'measure-fd':
            result['phase'] = 'fd-platform'
            measurement.require_platform(versions)
        result['phase'] = 'runtime-archives'
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w') as tar:
            for name in RUNTIME:
                tar.add(files[name], arcname=files[name].name, recursive=False)
        guest.command('set -eu\nmkdir -m 700 ' + GUEST + '/input\ntar -xf - -C ' + GUEST + '/input', data=data.getvalue())
        for name in RUNTIME:
            e = expected[name]
            actual = guest.command('sha256 -q ' + shlex.quote(GUEST + '/input/' + e['filename']))[1].decode().strip()
            if actual != e['archive']['sha256']:
                raise Refusal('transferred archive mismatch')
        if any(n not in stripped for n in RUNTIME):
            guest.command(shlex.join(['pkg', '-o', 'HANDLE_RC_SCRIPTS=false', 'add', *[GUEST + '/input/' + expected[n]['filename'] for n in RUNTIME if n not in stripped]]), seconds=600)
        result['phase'] = 'final-inventory'
        after = guest.inventory()
        final_inventory(before, after, expected)
        for name in RUNTIME:
            raw = guest.command(shlex.join(['pkg', 'info', '-R', '--raw-format', 'json-compact', name]))[1]
            installed = manifest(raw)
            e = expected[name]
            for key in ('name', 'version', 'origin', 'arch', 'options', 'deps', 'shlibs_required'):
                if installed.get(key, {} if key in ('options', 'deps') else None) != e.get(key, {} if key in ('options', 'deps') else None):
                    raise Refusal('runtime manifest mismatch')
        guest.command('set -eu\npkg check -d -a\npkg check -s -a', seconds=900)
        binaries = ['/usr/local/bin/' + b['name'] for b in admitted['executable_hashes']]
        binary_hashes = guest.command('set -eu\n' + '\n'.join('sha256 -q ' + shlex.quote(p) for p in binaries))[1].decode().splitlines()
        if binary_hashes != [b['sha256'] for b in admitted['executable_hashes']]:
            raise Refusal('installed executable mismatch')
        linked = library_paths(guest.command('set -eu\nldd ' + ' '.join(shlex.quote(p) for p in binaries))[1], binaries)
        if set(linked) != {p['path'] for p in admitted['linked_library_hashes']}:
            raise Refusal('changed linked library set')
        library_script = ('set -eu\nfor file in ' + ' '.join(shlex.quote(p) for p in linked) + '; do\n'
                          'canonical=$(realpath "$file")\n'
                          'printf "%s\\t%s\\t" "$file" "$canonical"\n'
                          'sha256 -q "$canonical" | tr "\\n" "\\t"\n'
                          'pkg which -q "$canonical"\ndone\n')
        observed_libraries = library_inventory(guest.command(library_script)[1], linked, after)
        for old in admitted['linked_library_hashes']:
            if old['path'].startswith('/usr/local/lib/') and observed_libraries[old['path']]['sha256'] != old['sha256']:
                raise Refusal('installed port library mismatch')
        result['linked_libraries'] = observed_libraries
        result['after_repository_provenance_sha256'] = base_repository(guest.command('set -eu\npkg -vv\nfind /etc/pkg /usr/local/etc/pkg/repos /usr/share/keys -type f -exec sha256 {} \\;\nfind /var/db/pkg -maxdepth 1 -name "*.sqlite" -exec sha256 {} \\;')[1])
        leftovers = guest.command(residue_script())[1]
        if leftovers.strip():
            raise Refusal('guest interpreter residue')
        result['after_audit'] = guest.audit(final=True)
        result['final_inventory_sha256'] = hashlib.sha256(json.dumps(after, sort_keys=True).encode()).hexdigest()
        result['final_package_count'] = len(after)
        if measurement is not None:
            result['phase'] = measurement_key.replace('_', '-')
            result[measurement_key] = measurement.execute(guest, args.measurement_artifact, pin)
            measurement.validate(pin, args.measurement_artifact)
        if collection is not None:
            result['phase'] = 'full-collection'
            # This transition stays inside the original live preparation lease.
            # No returned receipt/address/PID is a live handoff or new owner.
            result['full_collection'] = collection.execute(guest, args.collection_artifacts, pin,
                {'process': process, 'config': config, 'port': port, 'setup_key': key, 'preparation': result})
            collection.validate(pin, args.collection_artifacts)
        if custody.run(['git', '-C', str(ROOT), 'status', '--porcelain', '--untracked-files=no'])[1]:
            raise Refusal('candidate changed during preparation')
        if custody.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'])[1].decode().strip() != result['binding']['candidate']:
            raise Refusal('candidate changed during preparation')
        with custody.lock:
            if custody.terminal or time.monotonic() >= custody.deadline:
                raise Refusal('terminal preparation')
            result['prepared'] = True
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError, RecursionError):
        custody.terminal = True
    finally:
        joined = custody.close()
        result['joined'] = joined
        result['owned_handle_waits_joined'] = not custody.pending and all(p.poll() is not None for p in custody.children)
        result['command_IO_joined'] = all(c['joined'] for c in custody.records)
        if joined:
            for name in ('rotated.key', 'rotated.key.pub', 'bootstrap.key', 'ssh_config', 'known_hosts',
                         'collection.key', 'collection.key.pub', 'collection_ssh_config', 'collection_known_hosts'):
                (work / name).unlink(missing_ok=True)
        baseline = False
        if image is not None:
            try:
                bsd.verify_image(args.images, 'FreeBSD')
                verify_file(image, result['baseline_sha256'], readonly=True)
                baseline = True
            except (OSError, ValueError):
                baseline = False
        result['baseline_unchanged'] = baseline
        sources = binding_unchanged(result.get('binding'))
        result['source_binding_unchanged'] = bool(result.get('binding') and sources)
        result['aborted'] = custody.aborted
        result['passed'] = bool(result.get('prepared') and joined and baseline and sources and not custody.aborted and time.monotonic() < custody.deadline)
        result['commands'] = custody.records
        result['owned_child_waits'] = [{'pid': p.pid, 'program': Path(p.args[0]).name, 'exit': p.poll()} for p in custody.children]
        # Private evidence only. No live-VM handoff or public acceptance token.
        (work / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n')
        for number, handler in handlers.items():
            signal.signal(number, handler)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('prepare', 'measure-packet', 'measure-fd', 'collect-full'))
    parser.add_argument('--measurement-artifact', type=Path)
    parser.add_argument('--collection-artifacts', type=Path)
    parser.add_argument('--images', type=Path, required=True)
    parser.add_argument('--packages', type=Path, required=True)
    parser.add_argument('--private-output', type=Path, required=True)
    parser.add_argument('--allowed-signers', type=Path, required=True)
    args = parser.parse_args()
    if 'AERVIUM_CATALOG_OUTER' not in os.environ:
        parser.error('use catalog-campaign.py for owned total-budget execution')
    # Inherited by QEMU and every local command: a COW/log file cannot grow
    # beyond4GiB. No host limit or unrelated process is modified.
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_BYTES, FILE_BYTES))
    if (args.mode in ('measure-packet', 'measure-fd')) != (args.measurement_artifact is not None):
        parser.error('measurement artifact is required only for explicit measure-packet or measure-fd mode')
    if (args.mode == 'collect-full') != (args.collection_artifacts is not None):
        parser.error('collection artifacts are required only for explicit collect-full mode')
    try:
        result = prepare(args)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit('Catalog preparation refused before entry; no passing receipt.')
    if not result['passed']:
        raise SystemExit('Catalog preparation failed; private evidence retained, no native catalog admission.')
    if args.mode == 'prepare':
        print('Disposable catalog preparation passed after teardown; no installed helper or product acceptance.')
    elif args.mode == 'collect-full':
        print('Selected full catalog collection passed local teardown; outer campaign proof and independent native acceptance remain required.')
    else:
        print('Selected native primitives passed after teardown; no installed helper or product acceptance.')


if __name__ == '__main__':
    main()

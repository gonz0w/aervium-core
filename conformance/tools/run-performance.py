#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Record bounded operator performance evidence; no AWS calls or Core imports."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import urllib.request

_owner_spec = importlib.util.spec_from_file_location('performance_group_owner', Path(__file__).with_name('cli-guest.py'))
GROUP_OWNER = importlib.util.module_from_spec(_owner_spec)
_owner_spec.loader.exec_module(GROUP_OWNER)

ENVIRONMENT_KEYS = {'schema_version', 'environment_id', 'operator', 'vm_vcpus',
                    'vm_memory_mib', 'dedicated_vm', 'competing_load_controlled'}
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z')
TOOL_PATH = '/bin:/usr/bin:/sbin:/usr/sbin:/usr/local/bin'
CASES = {'recorded-environment', 'reviewed-executable-input', 'server-hash',
         'protected-operator-root', 'resolved-operator-root', 'private-file-audit-sink',
         'process-start', 'rss-observations', 'process-stop', 'child-peak-rss-observed',
         'fixture-removal', 'audit-file-sync', 'audit-file-close',
         'audit-redaction-and-exact-pairs', 'server-hash-unchanged', 'seed-99-users',
         'public-100-user-audit-ready-control', 'all-clients-warmup',
         'warmup-complete-audit-control', 'all-measured-requests-correct',
         'exact-public-measured-counters', 'operator-root-cleanup'}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def encoded_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('ambiguous JSON')
        result[key] = value
    return result


def load_json(text):
    return json.loads(text, object_pairs_hook=unique_object)


def environment_record(value):
    if not isinstance(value, dict) or set(value) != ENVIRONMENT_KEYS:
        raise ValueError('invalid environment record')
    if type(value['schema_version']) is not int or value['schema_version'] != 1:
        raise ValueError('invalid environment schema')
    if any(not isinstance(value[k], str) or not IDENTIFIER.fullmatch(value[k]) for k in ('environment_id', 'operator')):
        raise ValueError('invalid environment identifier')
    if type(value['vm_vcpus']) is not int or value['vm_vcpus'] != 2 or type(value['vm_memory_mib']) is not int or value['vm_memory_mib'] != 2048:
        raise ValueError('invalid VM configuration')
    if value['dedicated_vm'] is not True or value['competing_load_controlled'] is not True:
        raise ValueError('uncontrolled environment')
    return value


def checked(command, root, env, timeout=180):
    return subprocess.run(command, cwd=root, env=env, capture_output=True, check=True, timeout=timeout).stdout


def snapshot(root, env):
    if checked(['git', 'status', '--porcelain', '--untracked-files=all'], root, env).strip():
        raise ValueError('source must be clean')
    sha = checked(['git', 'rev-parse', 'HEAD'], root, env).decode().strip()
    if not re.fullmatch(r'[0-9a-f]{40}', sha):
        raise ValueError('invalid source revision')
    entries = []
    for raw in checked(['git', 'ls-tree', '-rz', '--full-tree', sha], root, env).split(b'\0'):
        if raw:
            description, relative = raw.split(b'\t', 1)
            mode, kind, blob = description.split(b' ')
            if mode not in (b'100644', b'100755') or kind != b'blob':
                raise ValueError('tracked source must be regular')
            entries.append((relative.decode(), blob))
    blobs = subprocess.run(['git', 'cat-file', '--batch'], cwd=root, env=env,
                           input=b'\n'.join(blob for _, blob in entries)+b'\n',
                           capture_output=True, check=True, timeout=180).stdout
    files = {}
    offset = 0
    for relative, blob in entries:
        end = blobs.index(b'\n', offset)
        oid, kind, size = blobs[offset:end].split(b' ')
        size = int(size)
        data = blobs[end+1:end+1+size]
        offset = end+1+size+1
        path = root / relative
        wanted = hashlib.sha256(data).hexdigest()
        if oid != blob or kind != b'blob' or path.is_symlink() or not path.is_file() or digest(path) != wanted:
            raise ValueError('working source differs from committed blob')
        files[relative] = wanted
    return {'sha': sha, 'files': files}


def verify_distribution(roots, work, env):
    pins = [load_json((root / 'tools/go-artifacts.json').read_text()) for root in roots]
    if pins[0] != pins[1] or pins[0]['version'] != 'go1.27.1':
        raise ValueError('toolchain pins differ')
    architecture = {'arm64': 'arm64', 'aarch64': 'arm64', 'amd64': 'amd64', 'x86_64': 'amd64'}.get(platform.machine())
    target = platform.system().lower() + '_' + str(architecture)
    artifact = pins[0]['artifacts'][target]
    if artifact['url'] != 'https://go.dev/dl/go1.27.1.' + target.replace('_', '-') + '.tar.gz':
        raise ValueError('unexpected artifact origin')
    archive = work / 'go.tar.gz'
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(artifact['url'], timeout=60) as response, archive.open('xb') as output:
        shutil.copyfileobj(response, output)
    if digest(archive) != artifact['sha256']:
        raise ValueError('archive mismatch')
    manifest = {}
    with tarfile.open(archive, 'r:gz') as package:
        for member in package:
            parts = Path(member.name).parts
            if not parts or parts[0] != 'go' or '..' in parts or not (member.isfile() or member.isdir()):
                raise ValueError('unexpected distribution member')
            if member.isfile():
                relative = str(Path(*parts[1:]))
                if relative in manifest:
                    raise ValueError('duplicate distribution member')
                source = package.extractfile(member)
                h = hashlib.sha256()
                for block in iter(lambda: source.read(1 << 20), b''):
                    h.update(block)
                manifest[relative] = h.hexdigest()
    verify_installed(roots, manifest)
    (work / 'go-files.json').write_text(json.dumps(manifest, sort_keys=True))
    for root in roots:
        checked(['sh', 'tools/go.sh', 'mod', 'verify'], root, env)
    return {'version': 'go1.27.1', 'archive_url': artifact['url'], 'archive_sha256': artifact['sha256'],
            'distribution_files': len(manifest), 'distribution_manifest_sha256': encoded_digest(manifest),
            'go_executable_sha256': manifest['bin/go'], 'both_installed_distributions_verified': True}


def verify_installed(roots, manifest):
    for root in roots:
        installed = root / '.tools/go'
        actual = {str(p.relative_to(installed)) for p in installed.rglob('*') if p.is_file()}
        if actual != set(manifest):
            raise ValueError('installed distribution file set differs')
        if any((installed / name).is_symlink() or digest(installed / name) != wanted for name, wanted in manifest.items()):
            raise ValueError('installed distribution differs')


def validate_report(report, smoke):
    safe_report(report, smoke)
    if not isinstance(report, dict) or report.get('schema_version') != 1 or report.get('requirement') != 'M1-PERF-001' or report.get('mode') != ('smoke' if smoke else 'release'):
        raise ValueError('invalid report scope')
    # Reject unknown fields before saving a child report; a future/raw field is
    # never implicitly safe because it happens to accompany a passing flag.
    allowed = {'schema_version', 'requirement', 'mode', 'sdk', 'environment', 'server_sha256',
               'identities', 'clients', 'warmup_requests', 'requests', 'errors', 'p50_ns', 'p95_ns',
               'p99_ns', 'measured_wall_ns', 'rss_peak_kib', 'rusage_peak_kib', 'rss_interval_ms',
               'audit_requests', 'samples', 'rss_samples', 'cases', 'budgets_met', 'release_accepted', 'passed'}
    if set(report) != allowed:
        raise ValueError('unknown report fields')
    if (report['identities'], report['clients'], report['warmup_requests'], report['requests'], report['audit_requests']) != (100, 32, 1024, 10000, 11123):
        raise ValueError('incomplete workload')
    cases = report['cases']
    if len(cases) != len(CASES) or {c['name'] for c in cases} != CASES or any(set(c) != {'id', 'name', 'passed'} or c['id'] != 'M1-PERF-001' or c['passed'] is not True for c in cases):
        raise ValueError('incomplete operator assertions')
    samples = report['samples']
    if len(samples) != 10000 or any(set(s) != {'action', 'latency_ns', 'passed'} or type(s['latency_ns']) is not int or s['latency_ns'] <= 0 or type(s['passed']) is not bool or s['action'] not in ('GetUser', 'GetCallerIdentity') for s in samples):
        raise ValueError('invalid samples')
    if sum(s['action'] == 'GetUser' for s in samples) != 5000:
        raise ValueError('incorrect workload mix')
    errors = sum(not s['passed'] for s in samples)
    values = sorted(s['latency_ns'] for s in samples)
    if report['errors'] != errors or any(report[key] != values[(10000 * p + 99)//100 - 1] for key, p in [('p50_ns', 50), ('p95_ns', 95), ('p99_ns', 99)]):
        raise ValueError('inconsistent percentile/error summary')
    rss = report['rss_samples']
    if not rss or any(set(s) != {'elapsed_us', 'rss_kib'} or type(s['elapsed_us']) is not int or s['elapsed_us'] < 0 or type(s['rss_kib']) is not int or s['rss_kib'] <= 0 for s in rss) or report['rss_interval_ms'] != 50:
        raise ValueError('invalid RSS samples')
    if type(report['rusage_peak_kib']) is not int or report['rusage_peak_kib'] <= 0 or report['rss_peak_kib'] != max(report['rusage_peak_kib'], max(s['rss_kib'] for s in rss)):
        raise ValueError('inconsistent peak memory')
    budgets = errors == 0 and report['p95_ns'] < 50_000_000 and report['rss_peak_kib'] < 128*1024
    if report['budgets_met'] is not budgets or report['release_accepted'] is not (not smoke and budgets) or report['passed'] is not (errors == 0 and (smoke or budgets)):
        raise ValueError('inconsistent acceptance')
    e = report['environment']
    keys = {'os', 'architecture', 'go', 'gomaxprocs', 'cpus', 'memory_bytes', 'kernel_release', 'userland_release', 'controlled_load_declared'}
    if set(e) != keys or e['os'] not in ('darwin', 'freebsd', 'openbsd', 'linux') or e['architecture'] not in ('amd64', 'arm64') or e['go'] != 'go1.27.1' or e['gomaxprocs'] != 2:
        raise ValueError('invalid environment fields')
    if any(e[k] and not re.fullmatch(r'15\.1-RELEASE(?:-p[0-9]+)?', e[k]) for k in ('kernel_release', 'userland_release')):
        raise ValueError('unsafe patch labels')
    patched = all(re.fullmatch(r'15\.1-RELEASE-p[0-9]+', e[k]) and int(e[k].split('-p')[1]) >= 4 for k in ('kernel_release', 'userland_release'))
    if not smoke and (e['os'] != 'freebsd' or e['architecture'] != 'amd64' or e['cpus'] != 2 or not 19*(1 << 30)//10 <= e['memory_bytes'] <= 21*(1 << 30)//10 or e['controlled_load_declared'] is not True or not patched):
        raise ValueError('unqualified release environment')
    if not re.fullmatch(r'[0-9a-f]{64}', report['server_sha256']) or report['sdk'] != 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1':
        raise ValueError('invalid tool provenance')
    return report


def safe_report(report, smoke):
    allowed = {'schema_version', 'requirement', 'mode', 'sdk', 'environment', 'server_sha256',
               'identities', 'clients', 'warmup_requests', 'requests', 'errors', 'p50_ns', 'p95_ns',
               'p99_ns', 'measured_wall_ns', 'rss_peak_kib', 'rusage_peak_kib', 'rss_interval_ms',
               'audit_requests', 'samples', 'rss_samples', 'cases', 'budgets_met', 'release_accepted', 'passed'}
    if not isinstance(report, dict) or set(report) != allowed or report['schema_version'] != 1 or report['requirement'] != 'M1-PERF-001' or report['mode'] != ('smoke' if smoke else 'release'):
        raise ValueError('unsafe report scope')
    if report['sdk'] != 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1' or not isinstance(report['server_sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', report['server_sha256']):
        raise ValueError('unsafe report provenance')
    integers = allowed - {'schema_version', 'requirement', 'mode', 'sdk', 'environment', 'server_sha256', 'samples', 'rss_samples', 'cases', 'budgets_met', 'release_accepted', 'passed'}
    if any(type(report[k]) is not int or not 0 <= report[k] <= 1 << 50 for k in integers) or any(type(report[k]) is not bool for k in ('budgets_met', 'release_accepted', 'passed')):
        raise ValueError('unsafe numeric report')
    if not isinstance(report['cases'], list) or len(report['cases']) > len(CASES) or any(not isinstance(c, dict) or set(c) != {'id', 'name', 'passed'} or c['id'] != 'M1-PERF-001' or c['name'] not in CASES or type(c['passed']) is not bool for c in report['cases']):
        raise ValueError('unsafe case fields')
    if not isinstance(report['samples'], list) or len(report['samples']) > 10000 or any(not isinstance(s, dict) or set(s) != {'action', 'latency_ns', 'passed'} or s['action'] not in ('', 'GetUser', 'GetCallerIdentity') or type(s['latency_ns']) is not int or not 0 <= s['latency_ns'] <= 660_000_000_000 or type(s['passed']) is not bool for s in report['samples']):
        raise ValueError('unsafe latency samples')
    if not isinstance(report['rss_samples'], list) or len(report['rss_samples']) > 15000 or any(not isinstance(s, dict) or set(s) != {'elapsed_us', 'rss_kib'} or type(s['elapsed_us']) is not int or not 0 <= s['elapsed_us'] <= 700_000_000 or type(s['rss_kib']) is not int or not 0 < s['rss_kib'] <= 1 << 40 for s in report['rss_samples']):
        raise ValueError('unsafe RSS samples')
    e = report['environment']
    keys = {'os', 'architecture', 'go', 'gomaxprocs', 'cpus', 'memory_bytes', 'kernel_release', 'userland_release', 'controlled_load_declared'}
    if not isinstance(e, dict) or set(e) != keys or e['os'] not in ('darwin', 'freebsd', 'openbsd', 'linux') or e['architecture'] not in ('amd64', 'arm64') or e['go'] != 'go1.27.1' or any(type(e[k]) is not int or not 0 <= e[k] <= 1 << 50 for k in ('gomaxprocs', 'cpus', 'memory_bytes')) or type(e['controlled_load_declared']) is not bool:
        raise ValueError('unsafe environment fields')
    if any(not isinstance(e[k], str) or e[k] and not re.fullmatch(r'15\.1-RELEASE(?:-p[0-9]+)?', e[k]) for k in ('kernel_release', 'userland_release')):
        raise ValueError('unsafe patch fields')
    return report


def invoke_probe(command, work, env):
    stdout, stderr = work / 'stdout.private', work / 'stderr.private'
    with stdout.open('xb') as out, stderr.open('xb') as err:
        process = subprocess.Popen(command, env=env, stdout=out, stderr=err, start_new_session=True)
        started = time.monotonic()
        try:
            while not GROUP_OWNER.leader_exited(process):
                if time.monotonic()-started > 660 or stdout.stat().st_size > 4 << 20 or stderr.stat().st_size > 1 << 20:
                    raise ValueError('probe deadline or output bound')
                time.sleep(0.1)
        except ChildProcessError:
            process = None # Lost reservation never authorizes a later signal.
            raise GROUP_OWNER.CleanupDebt(['leader reservation lost; no signal or second wait'])
        finally:
            if process is not None:
                GROUP_OWNER.retire_group(process, time.monotonic() + 5)
    if stdout.stat().st_size > 4 << 20 or stderr.stat().st_size > 1 << 20:
        raise ValueError('probe output bound')
    return load_json(stdout.read_text()), process.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path, help='new private evidence directory outside tracked source')
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--environment-record', type=Path)
    parser.add_argument('--core-sha')
    parser.add_argument('--conformance-sha')
    args = parser.parse_args()
    retain_private_work = False
    os.umask(0o077)
    stage = 'preflight'
    output = None
    try:
        declaration = None
        if not args.smoke:
            if platform.system() != 'FreeBSD' or not args.environment_record or not args.core_sha or not args.conformance_sha:
                raise ValueError('release inputs required')
            declaration = environment_record(load_json(args.environment_record.read_text()))
        core = args.core_root.resolve(strict=True)
        conformance = Path(__file__).resolve().parent.parent
        candidate_output = args.output.absolute()
        candidate_output.mkdir(mode=0o700)
        output = candidate_output
        work = output / 'private-work'
        work.mkdir(mode=0o700)
        env = {'PATH': TOOL_PATH, 'LC_ALL': 'C', 'LANG': 'C', 'TMPDIR': str(work), 'GOTRACEBACK': 'single'}
        sources = {'core': snapshot(core, env), 'conformance': snapshot(conformance, env)}
        if (args.core_sha and sources['core']['sha'] != args.core_sha) or (args.conformance_sha and sources['conformance']['sha'] != args.conformance_sha):
            raise ValueError('candidate mismatch')
        stage = 'toolchain'
        toolchain = verify_distribution([core, conformance], work, env)
        stage = 'build'
        server, probe = work / 'aervium-dev', work / 'performance-probe'
        checked(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o', str(server), './cmd/aervium-dev'], core, env)
        checked(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o', str(probe), './cmd/performance-probe'], conformance, env)
        binary_hashes = {'server_sha256': digest(server), 'probe_sha256': digest(probe)}
        cgo = checked(['sh', 'tools/go.sh', 'env', 'CGO_ENABLED'], core, env).decode().strip()
        if cgo not in ('0', '1'):
            raise ValueError('unexpected build mode')
        started = datetime.now(timezone.utc).isoformat()
        stage = 'workload'
        command = [str(probe), '-server', str(server)] + (['-smoke'] if args.smoke else ['-controlled-load'])
        report, code = invoke_probe(command, work, env)
        stage = 'report-validation'
        safe_report(report, args.smoke)
        if not report['passed']:
            # Preserve safe failed aggregate data, even if the subsequent full
            # acceptance validator finds incomplete counters or failed cases.
            (output / 'workload-failure.json').write_text(json.dumps({'passed': False, 'measurement': report, 'source_shas': {k: s['sha'] for k, s in sources.items()}, 'binary_hashes': binary_hashes}, sort_keys=True, indent=2)+'\n')
        validate_report(report, args.smoke)
        if report['server_sha256'] != binary_hashes['server_sha256'] or any(digest(p) != binary_hashes[k] for p, k in [(server, 'server_sha256'), (probe, 'probe_sha256')]):
            raise ValueError('binary changed')
        if code != (0 if report['passed'] else 1):
            raise ValueError('exit/report inconsistency')
        stage = 'post-run-verification'
        for name, root in [('core', core), ('conformance', conformance)]:
            if snapshot(root, env) != sources[name]:
                raise ValueError('source changed')
            checked(['sh', 'tools/go.sh', 'mod', 'verify'], root, env)
        verify_installed([core, conformance], load_json((work / 'go-files.json').read_text()))
        if digest(work / 'go.tar.gz') != toolchain['archive_sha256']:
            raise ValueError('archive changed')
        if any(work.glob('aervium-performance-*')):
            raise ValueError('operator fixture residue')
        result = {'schema_version': 1, 'scope': 'M1-PERF-001-operator-checkpoint',
                  'started_at': started, 'completed_at': datetime.now(timezone.utc).isoformat(),
                  'sources': {name: {'sha': s['sha'], 'tracked_files': len(s['files']), 'go_mod_sha256': s['files']['go.mod'], 'go_sum_sha256': s['files'].get('go.sum')} for name, s in sources.items()},
                  'source_manifest_sha256': encoded_digest(sources), 'toolchain': toolchain,
                  'python_version': platform.python_version(),
                  'build_flags': ['-trimpath', '-buildvcs=false'], 'build_cgo_enabled': cgo,
                  'binary_hashes': binary_hashes, 'environment_declaration': declaration,
                  'runner_sha256': digest(Path(__file__)), 'post_run_source_and_module_verification': True,
                  'no_aws_calls': True, 'candidate_role': 'reviewed performance checkpoint; final M1 acceptance separate',
                  'measurement': report, 'passed': report['passed']}
        stage = 'private-work-cleanup'
        shutil.rmtree(work)
        stage = 'publication'
        (output / 'source-manifest.json').write_text(json.dumps(sources, sort_keys=True, indent=2)+'\n')
        (output / 'report.json').write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
        print(json.dumps({'passed': result['passed'], 'mode': report['mode'], 'release_accepted': report['release_accepted'], 'requests': 10000, 'errors': report['errors']}))
        return 0 if result['passed'] else 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, GROUP_OWNER.CleanupDebt) as error:
        retain_private_work = isinstance(error, GROUP_OWNER.CleanupDebt)
        if output is not None and output.is_dir():
            try:
                failure = {'passed': False, 'stage': stage}
                if retain_private_work:
                    failure.update(cleanup_debt=True, cleanup_failures=error.failures,
                                   primary_failure_kind=error.primary_kind, private_work_retained=True)
                (output / 'failure.json').write_text(json.dumps(failure)+'\n')
            except OSError:
                pass
        print('Performance evidence failed at '+stage+'; raw tool output is not published.', file=sys.stderr)
        return 1
    finally:
        if not retain_private_work and output is not None and (output / 'private-work').is_dir():
            try:
                shutil.rmtree(output / 'private-work')
            except OSError:
                print('Private performance work cleanup failed.', file=sys.stderr)


if __name__ == '__main__':
    sys.exit(main())

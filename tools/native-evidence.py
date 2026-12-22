#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Manual native CI: stage candidates, execute guests and publish safe evidence.

Raw test/audit output remains private to the disposable VM. Only structured
allowlisted facts cross the SSH boundary. This is a development tool, not a
Core runtime dependency.
"""
import argparse
import hashlib
import io
import json
import os
import platform
import pwd
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
PHASE = 'arguments'
SSH_CONFIG = None
LOCAL_TARGETS = {
    'FreeBSD': {'release': '15.1', 'action': 'c46abacb49f09938ca4e1702d15d836285d694cc', 'builder': '2.2.8', 'python': 'python3.14'},
    'OpenBSD': {'release': '7.9', 'action': '5f7b2c933b8846a138361d6843c52af4bef5d945', 'builder': '2.1.0', 'python': 'python3.13'},
}

HOSTED_TARGETS = {
    'FreeBSD': {
        'release': '15.1-zfs', 'action': '811efaaac0668df8bfb8308c3ec997b5ab50037b',
        'builder': '2.2.9', 'python': 'python3.14', 'anyvm_version': '0.7.7',
        'image_archive_sha256': 'f79a71e6457455cb216146175aae83c7e280dc80a0c11ac433f86b025f1d279d',
        'launch_profile_sha256': 'ffa47d1cbc2b77a1dff61abd04a9ccf3ca6a58d7a5493de1447aa57845782c06',
        'qcow2_sha256': '5e86b09464ea6b0f04d14cb289fa2cb6934b6cb4e70b4567f4de800aeabbf824',
        'anyvm_sha256': '36b6f1e6ce978f22c1614725ad22b33b0df3476ee5496f993ac7b0960e561c79',
    },
    'OpenBSD': {
        'release': '7.9', 'action': 'f1ca8bc8ecc5b6ef7218e5b914836e067e1546d3',
        'builder': '2.1.1', 'python': 'python3.13', 'anyvm_version': '0.7.4',
        'anyvm_sha256': 'a1471b3238f367e10b92a47cb42a2ee868835d94a136c0fa9a02dee415b4db03',
    },
}


# Match the pinned Go wrapper's four workers during local emulation.
LOCAL_VM_PROFILE = {'cpu': 4, 'memory_mib': 4096}
# Retain complete expanded SDK outcomes while bounding the evidence envelope.
NATIVE_REPORT_MAX_BYTES = 32 << 20


class GateError(ValueError):
    """Only fixed, nonsecret diagnostics written by this harness."""


DIAGNOSTIC_PHASES = {
    'arguments', 'unknown', 'guest-source-verification', 'guest-source-manifest',
    'guest-package-digests', 'guest-os-provenance', 'guest-toolchain-bootstrap',
    'guest-foundation-smoke', 'guest-core-tests', 'guest-core-race-tests',
    'guest-core-build', 'guest-previous-core-verification',
    'guest-previous-core-tests', 'guest-previous-core-build',
    'guest-sdk-tests-build', 'guest-sdk-operator-probe',
    'guest-process-reset-build-probe', 'guest-isolation-build-probe',
    'guest-recovery-build-probe', 'guest-startup-build-probe',
    'guest-upgrade-build-probe', 'host-image-provenance',
    'host-verified-source-transfer', 'host-native-preparation',
    'host-patched-reboot', 'host-guest-execution',
}
DIAGNOSTIC_EXCEPTIONS = {
    'GateError', 'TimeoutExpired', 'JSONDecodeError', 'UnicodeError', 'OSError',
    'KeyError', 'TypeError', 'ValueError', 'SubprocessError', 'MemoryError',
    'unknown',
}
DIAGNOSTIC_PREFIX = 'Native evidence diagnostic: '


def diagnostic_summary(value):
    if (not isinstance(value, dict) or set(value) != {'phase', 'exception', 'errno'}
            or not isinstance(value['phase'], str) or value['phase'] not in DIAGNOSTIC_PHASES
            or not isinstance(value['exception'], str) or value['exception'] not in DIAGNOSTIC_EXCEPTIONS):
        raise GateError('invalid native exception diagnostic')
    number = value['errno']
    if (number is not None and (type(number) is not int or not -255 <= number <= 255)
            or value['exception'] != 'OSError' and number is not None):
        raise GateError('invalid native exception errno')
    return value


def exception_diagnostic(error):
    # Never export str(error), its arguments, paths, commands or captured output.
    kinds = (GateError, subprocess.TimeoutExpired, json.JSONDecodeError,
             UnicodeError, OSError, KeyError, TypeError, ValueError,
             subprocess.SubprocessError, MemoryError)
    kind = next((base.__name__ for base in kinds if isinstance(error, base)), 'unknown')
    number = getattr(error, 'errno', None) if kind == 'OSError' else None
    if type(number) is not int or not -255 <= number <= 255:
        number = None
    phase = PHASE if isinstance(PHASE, str) and PHASE in DIAGNOSTIC_PHASES else 'unknown'
    return diagnostic_summary({'phase': phase, 'exception': kind, 'errno': number})


def guest_diagnostic(stderr):
    # Only the bounded final diagnostic is considered; raw stderr stays private.
    for line in reversed(stderr[-8192:].decode('utf-8', errors='replace').splitlines()):
        if line.startswith(DIAGNOSTIC_PREFIX) and len(line) <= 512:
            try:
                value = diagnostic_summary(json.loads(line[len(DIAGNOSTIC_PREFIX):]))
                if value['phase'].startswith('guest-') or value['phase'] == 'unknown':
                    return value
            except (ValueError, KeyError, TypeError):
                pass
    return None


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def workspace_summary(value):
    fields = {'kind', 'candidate_path_mapping', 'total_bytes',
              'available_bytes_before_transfer', 'minimum_available_bytes'}
    if (not isinstance(value, dict) or set(value) != fields
            or value['kind'] != 'private-persistent-home-filesystem'
            or value['candidate_path_mapping'] != 'common-prefix-directory-alias'
            or any(type(value[key]) is not int for key in fields - {'kind', 'candidate_path_mapping'})
            or value['minimum_available_bytes'] != 4 << 30
            or not value['minimum_available_bytes'] <= value['available_bytes_before_transfer'] <= value['total_bytes'] <= 1 << 50):
        raise GateError('invalid native workspace capacity')
    return value


def capture(args, cwd=ROOT, timeout=1800):
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        save_command_failure(args, None, error.stdout or b'', error.stderr or b'')
        raise
    if result.returncode:
        # Never interpolate command output or CalledProcessError into CI logs.
        save_command_failure(args, result.returncode, result.stdout, result.stderr)
        raise GateError('native command failed')
    return result.stdout.decode('utf-8')


def save_command_failure(args, exit_code, stdout, stderr):
    """Retain only bounded diagnostic facts, never command arguments/output."""
    kind = 'other'
    if len(args) >= 3 and str(args[1]).endswith('tools/go.sh'):
        kind = {'test': 'go-test', 'vet': 'go-vet', 'mod': 'go-mod',
                'build': 'go-build', 'version': 'go-version'}.get(args[2], 'other')
    counts = {'pass': 0, 'skip': 0, 'fail': 0}
    failed = set()
    if kind == 'go-test':
        for line in stdout.splitlines():
            try:
                event = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(event, dict) or not isinstance(event.get('Action'), str) or event['Action'] not in counts:
                continue
            test = event.get('Test')
            if not isinstance(test, str):
                continue
            counts[event['Action']] += 1
            top = test.split('/', 1)[0]
            if event['Action'] == 'fail' and re.fullmatch(r'(?:Test|Fuzz)[A-Za-z0-9_]{1,120}', top):
                try:
                    failed.add(label(top))
                except GateError:
                    pass
    receipt = {'command_kind': kind, 'exit_code': exit_code,
               'command_deadline_exceeded': exit_code is None,
               'go_package_deadline_exceeded': b'panic: test timed out after ' in stdout + stderr,
               'terminal_tests': counts, 'failed_top_level_tests': sorted(failed)[:128]}
    private = ROOT / '.tools/native-private'
    private.mkdir(parents=True, exist_ok=True, mode=0o700)
    destination = private / 'command-failure.json'
    destination.write_text(json.dumps(receipt) + '\n')
    destination.chmod(0o600)


def go_test_profile(local=False):
    return {'kind': 'local-tcg' if local else 'native',
            'go_package_timeout_seconds': 3600 if local else 600,
            'command_timeout_seconds': 4500 if local else 1800}


def go_tests(root=ROOT, wrapper='tools/go.sh', race=False, local=False, parents=None):
    profile = go_test_profile(local)
    command = ['sh', wrapper, 'test', '-count=1', '-json',
               '-timeout=' + str(profile['go_package_timeout_seconds']) + 's']
    if race:
        command.append('-race')
    if parents is not None:
        if (not isinstance(parents, list) or not parents
                or any(not isinstance(name, str) or not re.fullmatch(r'(?:Test|Fuzz)[A-Z][A-Za-z0-9_]*', name)
                       for name in parents)
                or parents != sorted(set(parents))):
            raise GateError('invalid native test selection')
        for name in parents:
            label(name)
        command += ['-run', '^(' + '|'.join(parents) + ')$']
    command.append('./...')
    return test_summary(capture(command, root, timeout=profile['command_timeout_seconds']))


def declared_tests(root, candidate):
    verify_snapshot(root, candidate)
    if 'go.mod' not in candidate['files']:
        raise GateError('missing verified native test module')
    module = (root / 'go.mod').read_text().splitlines()[0].split()
    if len(module) != 2 or module[0] != 'module':
        raise GateError('invalid native test module')
    expected = set()
    for name in sorted(candidate['files']):
        if not name.endswith('_test.go'):
            continue
        source = (root / name).read_text()
        if '//go:build' in source:
            raise GateError('native test selection requires unconditional sources')
        directory = str(Path(name).parent)
        package = label(module[1] + ('' if directory == '.' else '/' + directory))
        for test in re.findall(r'^func ((?:Test|Fuzz)[A-Z][A-Za-z0-9_]*)\(', source, re.M):
            if test == 'TestMain':
                continue
            pair = (package, label(test))
            if pair in expected:
                raise GateError('duplicate native test declaration')
            expected.add(pair)
    if not expected:
        raise GateError('missing native test declarations')
    return expected


def listed_tests(lines):
    """Accept compiler-listed parent names only; never retain other Output."""
    found = set()
    for line in lines.splitlines():
        event = json.loads(line)
        if not isinstance(event, dict):
            raise GateError('invalid native test listing')
        if event.get('Action') == 'fail':
            raise GateError('native test listing failed')
        output = event.get('Output')
        if (event.get('Action') == 'output' and isinstance(output, str)
                and re.fullmatch(r'(?:Test|Fuzz)[A-Z][A-Za-z0-9_]*\n', output)):
            pair = (label(event['Package']), label(output.strip()))
            if pair in found:
                raise GateError('duplicate native listed test')
            found.add(pair)
    return found


def parent_digest(pairs):
    return hashlib.sha256(json.dumps(sorted(pairs), separators=(',', ':')).encode()).hexdigest()


def local_sdk_tests(root, candidate):
    """Partition all parent tests; each group keeps the existing deadline."""
    expected = declared_tests(root, candidate)
    profile = go_test_profile(True)
    listing = capture(['sh', 'tools/go.sh', 'test', '-count=1', '-json',
                       '-timeout=' + str(profile['go_package_timeout_seconds']) + 's',
                       '-list', '.', './...'], root, timeout=profile['command_timeout_seconds'])
    if listed_tests(listing) != expected:
        raise GateError('compiled native tests differ from verified source inventory')
    groups = [[] for _ in range(8)]
    for name in sorted({test for _, test in expected}):
        slot = int.from_bytes(hashlib.sha256(name.encode()).digest(), 'big') % len(groups)
        groups[slot].append(name)
    packages, tests, receipts = {}, {}, []
    for slot, parents in enumerate(groups):
        if not parents:
            continue
        required = {pair for pair in expected if pair[1] in parents}
        summary = go_tests(root, local=True, parents=parents)
        observed = {(row['package'], row['test']) for row in summary['tests'] if '/' not in row['test']}
        if observed != required or any((row['package'], row['test'].split('/', 1)[0]) not in required
                                       for row in summary['tests']):
            raise GateError('native shard has missing or unexpected tests')
        for row in summary['packages']:
            package, outcome = row['package'], row['outcome']
            if package in packages and packages[package] != outcome:
                raise GateError('inconsistent native shard package outcomes')
            packages[package] = outcome
        for row in summary['tests']:
            pair = (row['package'], row['test'])
            if pair in tests:
                raise GateError('duplicate native shard outcome')
            tests[pair] = row['outcome']
        receipts.append({'slot': slot, 'parent_count': len(required),
                         'parent_inventory_sha256': parent_digest(required),
                         'terminal_test_count': len(summary['tests']), 'passed': True})
    if {(package, test) for package, test in tests if '/' not in test} != expected:
        raise GateError('incomplete native shard union')
    return ({'packages': [{'package': key, 'outcome': value} for key, value in sorted(packages.items())],
             'tests': [{'package': key[0], 'test': key[1], 'outcome': value} for key, value in sorted(tests.items())]},
            {'kind': 'all-parents-sharded', 'selection': 'sha256-parent-name-modulo', 'slots': len(groups),
             'parent_count': len(expected), 'parent_inventory_sha256': parent_digest(expected),
             'shards': receipts})


def command_failure_summary(value):
    fields = {'command_kind', 'exit_code', 'command_deadline_exceeded',
              'go_package_deadline_exceeded', 'terminal_tests', 'failed_top_level_tests'}
    if not isinstance(value, dict) or set(value) != fields:
        raise GateError('invalid native failure receipt')
    if value['command_kind'] not in ('other', 'go-test', 'go-vet', 'go-mod', 'go-build', 'go-version'):
        raise GateError('invalid native failure category')
    code = value['exit_code']
    if code is not None and (type(code) is not int or code == 0 or not -255 <= code <= 255):
        raise GateError('invalid native failure status')
    if (type(value['command_deadline_exceeded']) is not bool
            or value['command_deadline_exceeded'] != (code is None)
            or type(value['go_package_deadline_exceeded']) is not bool):
        raise GateError('invalid native failure deadline')
    counts = value['terminal_tests']
    if (not isinstance(counts, dict) or set(counts) != {'pass', 'skip', 'fail'}
            or any(type(n) is not int or not 0 <= n <= 1000000 for n in counts.values())):
        raise GateError('invalid native failure counts')
    names = value['failed_top_level_tests']
    if not isinstance(names, list) or len(names) > 128:
        raise GateError('invalid native failure names')
    for name in names:
        if not isinstance(name, str) or not re.fullmatch(r'(?:Test|Fuzz)[A-Za-z0-9_]{1,120}', name):
            raise GateError('invalid native failure test')
        label(name)
    if names != sorted(set(names)):
        raise GateError('duplicate native failure test')
    return value


def snapshot(root):
    sha = capture(['git', 'rev-parse', 'HEAD'], root).strip()
    if not re.fullmatch('[0-9a-f]{40}', sha):
        raise GateError('candidate must be an exact commit')
    if capture(['git', 'status', '--porcelain'], root):
        raise GateError('candidate tracked files must be clean')
    files = capture(['git', 'ls-files', '-z'], root).split('\0')
    hashes = {}
    for name in filter(None, files):
        path = root / name
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
            raise GateError('candidate contains an unsafe file')
        hashes[name] = digest(path)
    return {'sha': sha, 'files': hashes}


def verify_snapshot(root, candidate):
    if not re.fullmatch('[0-9a-f]{40}', candidate['sha']) or not candidate['files']:
        raise GateError('invalid source manifest')
    for name, expected in candidate['files'].items():
        path = root / name
        if (Path(name).is_absolute() or '..' in Path(name).parts or path.is_symlink()
                or not path.resolve().is_relative_to(root.resolve()) or digest(path) != expected):
            raise GateError('native candidate differs from staged commit')


def label(value):
    # Allow only fixed test/package identifiers, never output from test logs.
    if not isinstance(value, str) or len(value) > 240 or not re.fullmatch(r'[A-Za-z0-9_./:+%=#~,-]+', value):
        raise GateError('unsafe evidence label')
    if re.search(r'(?:AKIA|ASIA)[A-Z0-9]{16}|github_pat_|gh[pousr]_', value):
        raise GateError('credential-like evidence label')
    return value


def archive_name(value):
    # Package filenames are OS/repository metadata, not Go test identifiers.
    # Encode punctuation/Unicode reversibly instead of applying test-name rules.
    if (not isinstance(value, str) or not value or len(value.encode()) > 255
            or '/' in value or re.search(r'(?:AKIA|ASIA)[A-Z0-9]{16}|github_pat_|gh[pousr]_', value)):
        raise GateError('unsafe package archive name')
    return quote(value, safe='._-')


def test_summary(lines):
    """Keep terminal Go test events; drop Output (including failed assertions)."""
    packages, tests = {}, {}
    for line in lines.splitlines():
        event = json.loads(line)
        action = event.get('Action')
        if action not in ('pass', 'fail', 'skip'):
            continue
        package = label(event['Package'])
        test = event.get('Test')
        if test:
            pair = (package, label(test))
            if pair in tests:
                raise GateError('duplicate native terminal test')
            tests[pair] = action
        else:
            if package in packages:
                raise GateError('duplicate native terminal package')
            packages[package] = action
    if not packages or not tests or any(value == 'fail' for value in (*packages.values(), *tests.values())):
        raise GateError('native tests did not pass')
    return {'packages': [{'package': key, 'outcome': value} for key, value in sorted(packages.items())],
            'tests': [{'package': key[0], 'test': key[1], 'outcome': value} for key, value in sorted(tests.items())]}


def sdk_pins(requirements):
    # Use the selected companion's direct requirements, independent of its reports.
    root = 'github.com/aws/aws-sdk-go-v2'
    labels = []
    for name, path in (('root', root), ('IAM', root + '/service/iam'), ('STS', root + '/service/sts')):
        pins = [m for m in requirements if m['Path'] == path]
        if (len(pins) != 1 or pins[0].get('Indirect')
                or not re.fullmatch(r'v1\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)', pins[0]['Version'])):
            raise GateError('invalid Conformance SDK pin')
        labels.append(name + ' ' + pins[0]['Version'])
    return ' / '.join(labels)


def sdk_summary(report, expected_sdk):
    return client_summary(report, 180, expected_sdk)


def reset_summary(report, expected_sdk):
    summary = client_summary(report, 60, expected_sdk)
    cases = summary['cases']
    names = {case['name'] for case in cases}
    required = {'operator-root-cleanup', 'graceful-graceful-fixture-removal'}
    for mode in ('graceful', 'killed'):
        required.update(mode + '-' + name for name in (
            'bootstrap-positive-control', 'user-key-positive-control', 'session-positive-control',
            'restart-same-authorities', 'unchanged-endpoints', 'fresh-bootstrap-and-ca',
            'new-bootstrap-positive-control', 'old-bootstrap-modeled-rejection',
            'old-user-key-modeled-rejection', 'old-session-modeled-rejection',
            'only-fresh-bootstrap-user', 'only-fresh-bootstrap-key', 'only-fresh-bootstrap-policy',
            'no-previous-roles', 'previous-marker-rejected', 'replacement-stop',
            'replacement-fixture-removal'))
    if (len(names) != 60 or not required.issubset(names)
            or any(case['id'] != 'M1-RESET-001' for case in cases)):
        raise GateError('incomplete native process-reset evidence')
    return summary


def client_summary(report, count, expected_sdk):
    if report.get('passed') is not True or len(report.get('cases', [])) != count:
        raise GateError('full native client/operator suite did not pass')
    cases = []
    for case in report['cases']:
        if case.get('passed') is not True:
            raise GateError('native SDK case failed')
        cases.append({'id': label(case['id']), 'name': label(case['name']), 'passed': True})
    # Exclude endpoints, errors, response values and any future added fields.
    sdk = report['sdk']
    if sdk != expected_sdk:
        raise GateError('unexpected SDK versions')
    return {'passed': True, 'sdk': sdk, 'cases': cases}


def isolation_summary(report, expected_sdk):
    summary = client_summary(report, 181, expected_sdk)
    cases = summary['cases']
    names = {case['name'] for case in cases}
    required = {'operator-root-cleanup'}
    for mode in ('different-account', 'same-account'):
        required.update(mode + '-' + name for name in (
            'independent-fixtures', 'distinct-immutable-identities',
            'configured-account-and-arn-relationship', 'concurrent-revocation-isolation',
            'a-old-trust-does-not-rebind', 'b-original-trust-unaffected',
            'a-deleted-role-session-rejected', 'b-original-session-unaffected',
            'a-recreated-user-new-id', 'a-recreated-role-new-id',
            'a-recreated-role-positive-control'))
        for side in ('a', 'b'):
            required.update(mode + '-' + side + '-' + name for name in (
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
    if (len(names) != 181 or not required.issubset(names)
            or any(case['id'] != 'IAM-ISOLATION-001' for case in cases)):
        raise GateError('incomplete native independent-fixture evidence')
    return summary


def recovery_summary(report, expected_sdk):
    summary = client_summary(report, 77, expected_sdk)
    cases = summary['cases']
    names = {case['name'] for case in cases}
    required = {'bootstrap-positive-control', 'user-policy-positive-control',
                'role-policy-positive-control', 'public-object-cleanup',
                'process-stop', 'fixture-removal', 'operator-root-cleanup'}
    actions = ('CreateUser', 'CreateRole', 'CreateAccessKey', 'PutUserPolicy',
               'PutRolePolicy', 'UpdateAssumeRolePolicy', 'DeleteUser', 'DeleteRole')
    for action in actions:
        required.update('precommit-' + action + '-' + suffix for suffix in (
            'truncated-wire-rejected', 'public-state-preserved'))
        required.add('postcommit-' + action + '-withheld-once')
        if action != 'CreateAccessKey':
            required.add('postcommit-' + action + '-reconciled')
    for action in ('PutUserPolicy', 'PutRolePolicy', 'UpdateAssumeRolePolicy'):
        required.update('postcommit-' + action + '-' + suffix for suffix in (
            'deny-observed', 'restored', 'positive-control'))
    required.update(('postcommit-CreateUser-retry-is-duplicate',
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
    if (len(names) != 77 or not required.issubset(names)
            or any(case['id'] != 'IAM-ATOMIC-001' for case in cases)):
        raise GateError('incomplete native response-recovery evidence')
    return summary


def startup_summary(report, expected_sdk):
    summary = client_summary(report, 170, expected_sdk)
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
    cases = summary['cases']
    if ({case['name'] for case in cases} != names
            or any(case['id'] != 'M1-RESET-001' for case in cases)):
        raise GateError('incomplete native startup-rejection evidence')
    return summary


def upgrade_summary(report, expected_sdk):
    summary = client_summary(report, 120, expected_sdk)
    required = {'distinct-reviewed-binaries', 'operator-root-cleanup'}
    for direction in ('upgrade', 'rollback'):
        for mode in ('graceful', 'killed'):
            prefix = direction + '-' + mode + '-'
            required.update(prefix + name for name in (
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
                required.add(prefix + 'graceful-fixture-removal')
    if ({case['name'] for case in summary['cases']} != required
            or any(case['id'] != 'M1-RESET-001' for case in summary['cases'])):
        raise GateError('incomplete native upgrade-rollback evidence')
    return summary


def verify_revision_pair(current, previous):
    if (not all(re.fullmatch('[0-9a-f]{40}', candidate['sha']) for candidate in (current, previous))
            or current['sha'] == previous['sha']):
        raise GateError('upgrade requires distinct source revisions')
    for name in ('.go-version', 'go.mod', 'go.sum', 'tools/go-artifacts.json'):
        expected = current['files'].get(name)
        optional_absent = name == 'go.sum' and expected is None
        valid_digest = isinstance(expected, str) and re.fullmatch('[0-9a-f]{64}', expected)
        if expected != previous['files'].get(name) or not (optional_absent or valid_digest):
            raise GateError('previous candidate requires separate dependency-toolchain review')
    product = {name for candidate in (current, previous) for name in candidate['files']
               if name.startswith(('cmd/', 'internal/')) and name.endswith('.go')
               and not name.endswith('_test.go')}
    if not any(current['files'].get(name) != previous['files'].get(name) for name in product):
        raise GateError('upgrade requires different product source')


def developer_package(root):
    """Keep exact pre-rename upgrade baselines buildable without editing them."""
    packages = [name for name in ('aervium-dev', 'bsdcloud-dev')
                if (root / 'cmd' / name / 'main.go').is_file()]
    if len(packages) != 1:
        raise GateError('missing or ambiguous developer command')
    return './cmd/' + packages[0]


def startup_capture(companion):
    """Drop root only for this probe; its own fixture loader retains UID checks.

    Verified, nonsecret binaries are copied out of the root-only build tree.
    Only the staging parent permits traversal; the unprivileged worker/fixtures
    remain 0700/0600. No source tree, cache, checkout credential or audit capture
    is exposed to the worker. Reports are captured privately and bounded.
    """
    with tempfile.TemporaryDirectory(prefix='aervium-startup-native-') as name:
        staging = Path(name)
        staging.chmod(0o711)
        worker = staging / 'worker'
        worker.mkdir(mode=0o700)
        credentials = {}
        if os.geteuid() == 0:
            account = pwd.getpwnam('nobody')
            if account.pw_uid <= 0:
                raise GateError('unprivileged native account missing')
            os.chown(worker, account.pw_uid, account.pw_gid)
            credentials = {'user': account.pw_uid, 'group': account.pw_gid, 'extra_groups': []}
        elif os.getuid() != os.geteuid():
            raise GateError('unexpected native operator identity')
        binaries = []
        for source in (companion / 'bin/startup-probe', ROOT / 'bin/aervium-dev'):
            destination = staging / source.name
            shutil.copyfile(source, destination)
            destination.chmod(0o555)
            if digest(destination) != digest(source):
                raise GateError('unprivileged binary copy differs')
            binaries.append(destination)
        result = subprocess.run([str(binaries[0]), '-server', str(binaries[1])],
                                cwd=worker, env={'TMPDIR': str(worker)},
                                capture_output=True, timeout=300, **credentials)
        if result.returncode or len(result.stdout) > (64 << 10):
            raise GateError('native unprivileged startup probe failed')
        return result.stdout.decode('utf-8')


def stage(args):
    document = {'core': snapshot(ROOT), 'conformance': None, 'previous_core': None}
    if bool(args.conformance) != bool(args.previous_core):
        raise GateError('paired lane requires a reviewed previous Core candidate')
    if args.conformance:
        document['conformance'] = snapshot(args.conformance.resolve())
        document['previous_core'] = snapshot(args.previous_core.resolve())
        verify_revision_pair(document['core'], document['previous_core'])
    destination = ROOT / '.tools/native-input.json'
    destination.parent.mkdir(exist_ok=True)
    destination.write_text(json.dumps(document) + '\n')
    print('Exact clean native candidates staged.')


def guest(args):
    global PHASE
    PHASE = 'guest-source-verification'
    os.umask(0o077)
    os.environ['PATH'] = '/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin'
    target = platform.system()
    if target != args.os or platform.machine() != 'amd64':
        raise GateError('unexpected native target')
    document = json.loads((ROOT / '.tools/native-input.json').read_text())
    PHASE = 'guest-source-manifest'
    verify_snapshot(ROOT, document['core'])
    if (bool(args.conformance) != bool(document['conformance'])
            or bool(args.previous_core) != bool(document['previous_core'])
            or bool(args.conformance) != bool(args.previous_core)):
        raise GateError('missing conformance candidate')
    private = ROOT / '.tools/native-private'
    private.mkdir(exist_ok=True)
    PHASE = 'guest-package-digests'
    packages = sorted((private / 'packages').rglob('*'))
    archives = [{'name': archive_name(path.name), 'sha256': digest(path)} for path in packages if path.is_file()]
    if not archives:
        raise GateError('retrieved package digests missing')
    PHASE = 'guest-os-provenance'
    report = {'test_id': 'M1-NATIVE-001', 'scope': 'core-components', 'passed': False,
              'os': target, 'uname': capture(['uname', '-a']).strip(),
              'python': platform.python_version(), 'core_sha': document['core']['sha'],
              'patch_method': label((private / 'patch-method').read_text().strip()),
              'package_archives': archives}
    if target == 'FreeBSD':
        report['patch_level'] = capture(['freebsd-version', '-ku']).splitlines()
        report['packages'] = capture(['pkg', 'info', '-a']).splitlines()
    else:
        report['patch_level'] = capture(['syspatch', '-l']).splitlines()
        report['packages'] = capture(['pkg_info', '-a']).splitlines()
        if capture(['syspatch', '-c']).strip():
            raise GateError('unapplied OpenBSD patches remain')
    PHASE = 'guest-foundation-smoke'
    capture(['sh', 'tools/bsd-foundation-smoke.sh', target])
    PHASE = 'guest-toolchain-bootstrap'
    capture([sys.executable, 'tools/bootstrap-go.py'])
    report['go'] = capture(['sh', 'tools/go.sh', 'version']).strip()
    report['go_archive_sha256'] = (ROOT / '.tools/go-archive.sha256').read_text().strip()
    capture(['sh', 'tools/go.sh', 'mod', 'verify'])
    capture(['sh', 'tools/go.sh', 'vet', './...'])
    PHASE = 'guest-core-tests'
    local = getattr(args, 'local', False)
    report['test_execution_profile'] = go_test_profile(local)
    report['core_tests'] = go_tests(local=local)
    if target == 'FreeBSD':
        PHASE = 'guest-core-race-tests'
        report['core_race_tests'] = go_tests(race=True, local=local)
    else:
        report['core_race_tests'] = {'supported': False, 'reason': 'Go race detector unavailable for openbsd/amd64'}
    PHASE = 'guest-core-build'
    capture(['sh', 'tools/go.sh', 'build', '-trimpath', '-buildvcs=false', '-o', 'bin/aervium-dev', './cmd/aervium-dev'])
    report['core_binary_sha256'] = digest(ROOT / 'bin/aervium-dev')
    if args.conformance:
        PHASE = 'guest-previous-core-verification'
        previous = args.previous_core.resolve()
        verify_snapshot(previous, document['previous_core'])
        verify_revision_pair(document['core'], document['previous_core'])
        report['previous_core_sha'] = document['previous_core']['sha']
        report['previous_core_go_mod_sha256'] = digest(previous / 'go.mod')
        # Use this reviewed toolchain wrapper in the previous checkout; do not
        # execute older bootstrap/build scripts or modify its tracked source.
        go = str(ROOT / 'tools/go.sh')
        capture(['sh', go, 'mod', 'verify'], previous)
        capture(['sh', go, 'vet', './...'], previous)
        PHASE = 'guest-previous-core-tests'
        report['previous_core_tests'] = go_tests(previous, go, local=local)
        if target == 'FreeBSD':
            report['previous_core_race_tests'] = go_tests(previous, go, race=True, local=local)
        else:
            report['previous_core_race_tests'] = {'supported': False, 'reason': 'Go race detector unavailable for openbsd/amd64'}
        PHASE = 'guest-previous-core-build'
        capture(['sh', go, 'build', '-trimpath', '-buildvcs=false', '-o', 'bin/aervium-dev', developer_package(previous)], previous)
        report['previous_core_binary_sha256'] = digest(previous / 'bin/aervium-dev')
        if report['previous_core_binary_sha256'] == report['core_binary_sha256']:
            raise GateError('upgrade requires different product binaries')
        PHASE = 'guest-sdk-tests-build'
        companion = args.conformance.resolve()
        verify_snapshot(companion, document['conformance'])
        capture([sys.executable, 'tools/bootstrap-go.py'], companion)
        capture(['sh', 'tools/go.sh', 'mod', 'verify'], companion)
        manifest = json.loads(capture(['sh', 'tools/go.sh', 'mod', 'edit', '-json'], companion))
        expected_sdk = sdk_pins(manifest['Require'])
        capture(['sh', 'tools/go.sh', 'vet', './...'], companion)
        if local and target == 'OpenBSD':
            report['conformance_tests'], report['sdk_test_shards'] = local_sdk_tests(companion, document['conformance'])
        else:
            report['conformance_tests'] = go_tests(companion, local=local)
        capture(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', 'bin/identity-probe', './cmd/identity-probe'], companion)
        report['probe_binary_sha256'] = digest(companion / 'bin/identity-probe')
        PHASE = 'guest-sdk-operator-probe'
        report['sdk'] = sdk_summary(json.loads(capture([sys.executable, 'tools/run-local-probe.py', '--roles', '--diagnostics',
                                                      '--server', str(ROOT / 'bin/aervium-dev')], companion)), expected_sdk)
        PHASE = 'guest-process-reset-build-probe'
        capture(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', 'bin/reset-probe', './cmd/reset-probe'], companion)
        report['reset_binary_sha256'] = digest(companion / 'bin/reset-probe')
        report['process_reset'] = reset_summary(json.loads(capture([
            str(companion / 'bin/reset-probe'), '-server', str(ROOT / 'bin/aervium-dev')], companion, timeout=300)), expected_sdk)
        PHASE = 'guest-isolation-build-probe'
        capture(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', 'bin/isolation-probe', './cmd/isolation-probe'], companion)
        report['isolation_binary_sha256'] = digest(companion / 'bin/isolation-probe')
        report['isolation'] = isolation_summary(json.loads(capture([
            str(companion / 'bin/isolation-probe'), '-server', str(ROOT / 'bin/aervium-dev')], companion, timeout=300)), expected_sdk)
        PHASE = 'guest-recovery-build-probe'
        capture(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', 'bin/recovery-probe', './cmd/recovery-probe'], companion)
        report['recovery_binary_sha256'] = digest(companion / 'bin/recovery-probe')
        report['recovery'] = recovery_summary(json.loads(capture([
            str(companion / 'bin/recovery-probe'), '-server', str(ROOT / 'bin/aervium-dev')], companion, timeout=300)), expected_sdk)
        PHASE = 'guest-startup-build-probe'
        capture(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', 'bin/startup-probe', './cmd/startup-probe'], companion)
        report['startup_binary_sha256'] = digest(companion / 'bin/startup-probe')
        report['startup'] = startup_summary(json.loads(startup_capture(companion)), expected_sdk)
        PHASE = 'guest-upgrade-build-probe'
        capture(['sh', 'tools/go.sh', 'build', '-trimpath', '-o', 'bin/upgrade-probe', './cmd/upgrade-probe'], companion)
        report['upgrade_binary_sha256'] = digest(companion / 'bin/upgrade-probe')
        report['upgrade'] = upgrade_summary(json.loads(capture([
            str(companion / 'bin/upgrade-probe'), '-server', str(ROOT / 'bin/aervium-dev'),
            '-previous-server', str(previous / 'bin/aervium-dev')], companion, timeout=300)), expected_sdk)
        report['conformance_sha'] = document['conformance']['sha']
        report['sdk_go_sum_sha256'] = digest(companion / 'go.sum')
        report['scope'] = 'core-components-sdk-operator-reset-isolation-recovery-startup-upgrade'
    report['passed'] = True
    (ROOT / '.tools/native-guest.json').write_text(json.dumps(report) + '\n')


def ssh(os_name, command, timeout=1800, check=True, data=None):
    options = ['-F', str(SSH_CONFIG)] if SSH_CONFIG else []
    result = subprocess.run(['ssh', *options, '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', os_name.lower(), command],
                            capture_output=True, timeout=timeout, input=data)
    if check and result.returncode:
        if PHASE == 'host-native-preparation':
            # Base/package setup occurs before any product credentials exist.
            print(result.stderr[:8192].decode('utf-8', errors='replace'), file=sys.stderr)
        for line in result.stderr[-8192:].decode('utf-8', errors='replace').splitlines():
            match = re.fullmatch(r'Native evidence gate failed during ([a-z-]+)\.', line)
            if match and match[1] in DIAGNOSTIC_PHASES:
                print('Native evidence gate failed during ' + match[1] + '.', file=sys.stderr)
        diagnostic = guest_diagnostic(result.stderr)
        if diagnostic is not None:
            print(DIAGNOSTIC_PREFIX + json.dumps(diagnostic, sort_keys=True), file=sys.stderr)
        error = GateError('native SSH command failed')
        error.diagnostic = diagnostic
        raise error
    return result


def source_archive(root, candidate, manifest=None):
    """Never copy .git, caches, runner temporaries or any untracked fixtures."""
    verify_snapshot(root, candidate)
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w') as archive:
        for name in sorted(candidate['files']):
            archive.add(root / name, arcname=name, recursive=False)
        if manifest is not None:
            encoded = (json.dumps(manifest) + '\n').encode()
            info = tarfile.TarInfo('.tools/native-input.json')
            info.size, info.mode = len(encoded), 0o600
            archive.addfile(info, io.BytesIO(encoded))
    return data.getvalue()


def transfer(os_name, root, candidate, manifest=None):
    directory = shlex.quote(str(root.resolve()))
    ssh(os_name, 'mkdir -p ' + directory + ' && tar -xf - -C ' + directory,
        timeout=120, data=source_archive(root, candidate, manifest))


def decode_native_report(data):
    if len(data) > NATIVE_REPORT_MAX_BYTES:
        raise GateError('native report exceeds limit')
    report = json.loads(data)
    if not isinstance(report, dict):
        raise GateError('native report must be an object')
    return report


def hosted_freebsd_disk(data):
    pins = HOSTED_TARGETS['FreeBSD']
    return data / 'freebsd' / ('v' + pins['builder']) / ('freebsd-' + pins['release'] + '.qcow2')


def stage_freebsd_image(data):
    """Prepopulate anyvm's pinned builder directory on the disposable hosted runner."""
    pins = HOSTED_TARGETS['FreeBSD']
    disk = hosted_freebsd_disk(data)
    builder_dir = disk.parent
    url = f'https://github.com/anyvm-org/freebsd-builder/releases/download/{builder_dir.name}/{disk.name}.zst'
    with tempfile.TemporaryDirectory(dir=data) as temporary:
        bundle = Path(temporary) / 'bundle'
        bundle.mkdir()
        image = bundle / disk.name
        profile = image.with_suffix('.profile.json')
        shutil.copyfile(ROOT / 'tools/hosted-freebsd' / profile.name, profile)
        if digest(profile) != pins['launch_profile_sha256']:
            raise GateError('FreeBSD launch profile checksum mismatch')
        profile.chmod(0o400)
        archive = Path(temporary) / (disk.name + '.zst')
        subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location',
                        '--proto', '=https', '--proto-redir', '=https', '--max-time', '480',
                        '--max-filesize', '1026113328', '--output', str(archive), url], check=True)
        if digest(archive) != pins['image_archive_sha256']:
            raise GateError('FreeBSD archive checksum mismatch')
        with image.open('xb') as output:
            subprocess.run(['zstd', '-dcq', '-M128MB', str(archive)], stdout=output, check=True, timeout=600)
        if digest(image) != pins['qcow2_sha256']:
            raise GateError('FreeBSD baseline checksum mismatch')
        image.chmod(0o400)
        builder_dir.parent.mkdir(exist_ok=True)
        bundle.rename(builder_dir)


def require_freebsd_zfs_root():
    mounts = ssh('FreeBSD', '/sbin/mount -p', timeout=30).stdout.splitlines()
    roots = [fields for fields in (line.split() for line in mounts)
             if len(fields) >= 2 and fields[1] == b'/']
    if len(roots) != 1 or len(roots[0]) != 6 or roots[0][2] != b'zfs':
        raise GateError('FreeBSD root filesystem must be ZFS')


def execute(args):
    global PHASE
    PHASE = 'host-image-provenance'
    os.umask(0o077)
    data = args.vm_data.resolve()
    images = list(data.rglob('*.qcow2'))
    if len(images) != 1:
        raise GateError('expected one baseline VM image')
    local = getattr(args, 'local', False)
    target = (LOCAL_TARGETS if local else HOSTED_TARGETS)[args.os]
    if local:
        pins = json.loads((ROOT / 'tools/local-bsd-images.json').read_text())[args.os.lower()]
        if digest(images[0]) != pins['qcow2_sha256'] or SSH_CONFIG is None:
            raise GateError('unreviewed local VM baseline or missing private SSH configuration')
        host = {**target, 'backend': 'local-qemu', 'acceleration': 'tcg',
                'host_os': platform.system(), 'host_arch': platform.machine(),
                'image_archive_sha256': pins['assets'][images[0].name + '.zst']['sha256'],
                'baseline_qcow2_sha256': digest(images[0]), **LOCAL_VM_PROFILE,
                'qemu': capture(['qemu-system-x86_64', '--version']).splitlines()[0]}
        if getattr(args, 'guest_workspace', None) is not None:
            host['guest_workspace'] = workspace_summary(args.guest_workspace)
    else:
        helpers = list(args.actions_dir.resolve().glob('vmactions/*/*/anyvm.py'))
        if len(helpers) != 1 or digest(helpers[0]) != target['anyvm_sha256']:
            raise GateError('unreviewed anyvm helper')
        baseline_digest = digest(images[0])
        if args.os == 'FreeBSD':
            disk = hosted_freebsd_disk(data)
            if images[0] != disk or disk.is_symlink() or baseline_digest != target['qcow2_sha256']:
                raise GateError('FreeBSD baseline checksum mismatch')
            profile = disk.with_suffix('.profile.json')
            if profile.is_symlink() or not profile.is_file() or digest(profile) != target['launch_profile_sha256']:
                raise GateError('FreeBSD launch profile checksum mismatch')
        host = {**target,
                'baseline_qcow2_sha256': baseline_digest, 'cpu': 2, 'memory_mib': 4096,
                'qemu': capture(['qemu-system-x86_64', '--version']).splitlines()[0]}
    if args.os == 'FreeBSD':
        require_freebsd_zfs_root()
    manifest = json.loads((ROOT / '.tools/native-input.json').read_text())
    PHASE = 'host-verified-source-transfer'
    transfer(args.os, ROOT, manifest['core'], manifest)
    if args.conformance:
        transfer(args.os, args.conformance, manifest['conformance'])
        transfer(args.os, args.previous_core, manifest['previous_core'])
    PHASE = 'host-native-preparation'
    ssh(args.os, 'cd ' + shlex.quote(str(ROOT)) + ' && sh tools/bsd-native-prepare.sh', timeout=7200 if local else 1800)
    before = ssh(args.os, '/sbin/sysctl -n kern.boottime', timeout=30).stdout
    PHASE = 'host-patched-reboot'
    ssh(args.os, '/sbin/shutdown -r now', timeout=30, check=False)
    deadline = time.monotonic() + (1200 if local else 240)
    while time.monotonic() < deadline:
        time.sleep(5)
        state = ssh(args.os, '/sbin/sysctl -n kern.boottime', timeout=15, check=False)
        if state.returncode == 0 and state.stdout != before:
            break
    else:
        raise GateError('patched VM did not reboot before deadline')
    if args.os == 'FreeBSD':
        require_freebsd_zfs_root()
        host['root_filesystem'] = 'zfs'
    command = [target['python'], str(ROOT / 'tools/native-evidence.py'), 'guest', '--os', args.os]
    if local:
        command.append('--local')
    if args.conformance:
        command += ['--conformance', str(args.conformance.resolve()), '--previous-core', str(args.previous_core.resolve())]
    PHASE = 'host-guest-execution'
    try:
        ssh(args.os, 'export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin; cd '
            + shlex.quote(str(ROOT)) + ' && ' + shlex.join(command), timeout=14400 if local else 1800)
    except (GateError, OSError, subprocess.SubprocessError) as error:
        if local:
            safe = None
            try:
                failure = ssh(args.os, 'cat ' + shlex.quote(str(ROOT / '.tools/native-private/command-failure.json')),
                              timeout=30, check=False)
                if failure.returncode == 0 and len(failure.stdout) <= 65536:
                    safe = command_failure_summary(json.loads(failure.stdout))
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            diagnostic = getattr(error, 'diagnostic', None)
            if diagnostic is not None:
                try:
                    diagnostic = diagnostic_summary(diagnostic)
                except (ValueError, KeyError, TypeError):
                    diagnostic = None
            directory = ROOT / '.tools/native-failures'
            directory.mkdir(exist_ok=True, mode=0o700)
            receipt = {'passed': False, 'os': args.os, 'failure': safe,
                       'diagnostic': diagnostic, 'host_diagnostic': exception_diagnostic(error),
                       'core_sha': manifest['core']['sha'],
                       'conformance_sha': (manifest['conformance'] or {}).get('sha')}
            destination = directory / (args.os.lower() + '.json')
            destination.write_text(json.dumps(receipt, indent=2) + '\n')
            destination.chmod(0o600)
        raise
    result = ssh(args.os, 'cat ' + shlex.quote(str(ROOT / '.tools/native-guest.json')), timeout=30)
    report = decode_native_report(result.stdout)
    manifest = json.loads((ROOT / '.tools/native-input.json').read_text())
    if (report.get('passed') is not True or report.get('os') != args.os
            or report.get('core_sha') != manifest['core']['sha']
            or report.get('conformance_sha') != (manifest['conformance'] or {}).get('sha')
            or report.get('previous_core_sha') != (manifest['previous_core'] or {}).get('sha')
            or report.get('test_execution_profile') != go_test_profile(local)):
        raise GateError('native evidence does not match candidates')
    report['vm'] = host
    report['source_manifest_sha256'] = digest(ROOT / '.tools/native-input.json')
    report['run_id'] = os.environ.get('GITHUB_RUN_ID', 'local')
    destination = getattr(args, 'report_dir', ROOT / '.tools/native-report')
    destination.mkdir(parents=True, exist_ok=True)
    (destination / (args.os.lower() + '.json')).write_text(json.dumps(report, indent=2) + '\n')
    print(f"{args.os} native {report['scope']} passed; sanitized evidence ready.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['stage', 'stage-freebsd-image', 'guest', 'execute'])
    parser.add_argument('--os', choices=list(HOSTED_TARGETS))
    parser.add_argument('--conformance', type=Path)
    parser.add_argument('--previous-core', type=Path)
    parser.add_argument('--vm-data', type=Path)
    parser.add_argument('--actions-dir', type=Path)
    parser.add_argument('--local', action='store_true', help='bounded local TCG correctness profile')
    args = parser.parse_args()
    try:
        if args.mode == 'stage':
            stage(args)
        elif args.mode == 'stage-freebsd-image':
            if args.vm_data is None:
                parser.error('stage-freebsd-image requires --vm-data')
            stage_freebsd_image(args.vm_data)
        elif args.mode == 'guest':
            guest(args)
        else:
            execute(args)
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, MemoryError) as error:
        diagnostic = exception_diagnostic(error)
        print(DIAGNOSTIC_PREFIX + json.dumps(diagnostic, sort_keys=True), file=sys.stderr)
        print('Native evidence gate failed during ' + diagnostic['phase'] + '.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

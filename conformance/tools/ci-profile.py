#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Conservative required-job selection; unknown changes receive full quality."""
import os
import re
import subprocess
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]


def documentation(name):
    path = PurePosixPath(name)
    return (path.suffix == '.md' and len(path.parts) == 1
            or path.parts[0] == 'docs' and path.suffix in ('.md', '.json')
            or name == 'LICENSE')


# Reviewed leaf helpers and their direct/dependent regression fixtures.
# Register new helpers here in a full-validated change before relying on focus.
GROUPS = {
    'access_key_bounds': ['user_key_required'],
    'key_pagination': ['key_pagination'],
    'role_boundaries': ['role_boundaries'],
    'role_create_bounds': ['role_create_bounds'],
    'role_create_trust_documents': ['role_create_trust_documents'],
    'role_name_bounds': ['role_name_bounds', 'role_policy_required'],
    'role_pagination': ['role_pagination'],
    'role_policy_document_inputs': ['role_policy_document_inputs', 'role_policy_required'],
    'role_policy_name_bounds': ['role_policy_name_bounds', 'role_policy_required'],
    'role_policy_pagination': ['role_policy_pagination'],
    'role_required': ['role_required'],
    'role_update_trust_documents': ['role_update_trust_documents', 'role_policy_required'],
    'session_key_targets': ['session_key_targets'],
    'user_create_bounds': ['user_create_bounds'],
    'user_name_bounds': ['user_key_required'],
    'user_pagination': ['user_pagination'],
    'user_policy_document_inputs': ['user_policy_document_inputs', 'user_key_required'],
    'user_policy_name_bounds': ['user_policy_name_bounds', 'user_key_required'],
    'user_policy_pagination': ['user_policy_pagination'],
    'user_policy_required': ['user_policy_required'],
    'user_policy_quota': ['user_policy_quota'],
}
COMMON = ('errors', 'fields', 'mutation_state', 'probe', 'sdk_errors',
          'session_fields', 'success', 'success_transport')
GLUE = {'internal/probe/iam.go', 'internal/probe/roles.go'}
# Standalone Python operator tools are covered by the always-run foundation suite.
# Registration itself changes this shared selector and therefore receives full quality.
PYTHON_ONLY = {'tools/cli-guest.py', 'tools/cli-vm.py', 'tools/tests/test_cli_isolation.py'}


def test_names(files, root):
    names = set()
    for name in files:
        text = (root / name).read_text()
        if '//go:build' in text or '// +build' in text:
            raise ValueError('Conditional focused test fixture')
        found = re.findall(r'^func ((?:Test|Fuzz)[A-Za-z0-9_]+)\(', text, re.M)
        if not found:
            raise ValueError('No declared tests in focused fixture')
        names.update(found)
    return sorted(names)


def selection(names, root=ROOT):
    names = set(names)
    if any(not name or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts for name in names):
        return {'profile': 'full'}
    code = {name for name in names if not documentation(name)}
    if not names:
        return {'profile': 'full'}
    if not code or code <= PYTHON_ONLY:
        return {'profile': 'foundation'}
    files = {'internal/probe/' + stem + '_test.go' for stem in COMMON}
    helpers = set()
    covered = set()
    for stem, dependencies in GROUPS.items():
        paths = {'internal/probe/' + stem + '.go', 'internal/probe/' + stem + '_test.go'}
        if code & paths:
            helpers.add(stem)
            covered.update(paths)
            files.update('internal/probe/' + test + '_test.go' for test in dependencies)
    # Workflow wiring may accompany a registered leaf. By itself it is shared/uncertain.
    if not helpers or code - covered - GLUE:
        return {'profile': 'full'}
    if ('internal/probe/iam.go' in code and not any(stem.startswith(('user_', 'access_key', 'key_')) for stem in helpers)
            or 'internal/probe/roles.go' in code and not any(stem.startswith(('role_', 'session_')) for stem in helpers)):
        return {'profile': 'full'}
    files.update(name for name in code if name.endswith('_test.go'))
    try:
        tests = test_names(files, root)
    except (OSError, UnicodeError, ValueError):
        return {'profile': 'full'}
    return {'profile': 'focused', 'packages': ['./internal/probe'], 'tests': tests}


def plan(event, base='', head='', run=subprocess.run, root=ROOT):
    if event == 'push':
        return {'profile': 'foundation'}
    if event != 'pull_request' or not all(re.fullmatch('[0-9a-f]{40}', sha) for sha in (base, head)):
        return {'profile': 'full'}
    try:
        result = run(['git', 'diff', '--name-status', '--no-renames', '-z', base + '...' + head],
                     capture_output=True, check=True)
        fields = result.stdout.decode().split('\0')
        if fields[-1] != '' or len(fields) % 2 != 1:
            return {'profile': 'full'}
        changes = list(zip(fields[0:-1:2], fields[1:-1:2]))
        # Renames become delete/add; even a removed documentation file is conservative.
        if not changes or any(status not in ('A', 'M') or not name for status, name in changes):
            return {'profile': 'full'}
        return selection([name for _, name in changes], root)
    except (OSError, UnicodeError, subprocess.SubprocessError, ValueError):
        return {'profile': 'full'}


def profile(event, base='', head='', run=subprocess.run):
    return plan(event, base, head, run)['profile']


if __name__ == '__main__':
    print(profile(os.environ.get('CI_EVENT', ''), os.environ.get('BASE_SHA', ''),
                  os.environ.get('HEAD_SHA', '')))

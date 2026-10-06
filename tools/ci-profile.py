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


PACKAGES = {
    'internal/devserver',
    'internal/identity',
    'internal/policy',
    'internal/queryapi',
    'internal/sigv4',
}


def selection(names, root=ROOT):
    names = set(names)
    if any(not name or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts for name in names):
        return {'profile': 'full'}
    code = {name for name in names if not documentation(name)}
    if not names:
        return {'profile': 'full'}
    if not code:
        return {'profile': 'foundation'}
    packages = set()
    for name in code:
        path = PurePosixPath(name)
        if str(path.parent) not in PACKAGES or not name.endswith('_test.go'):
            return {'profile': 'full'}
        try:
            text = (root / name).read_text()
        except (OSError, UnicodeError):
            return {'profile': 'full'}
        if '//go:build' in text or '// +build' in text or 'func Fuzz' in text or not re.search(r'^func Test[A-Za-z0-9_]+\(', text, re.M):
            return {'profile': 'full'}
        packages.add('./' + str(path.parent))
    return {'profile': 'focused', 'packages': sorted(packages), 'tests': []}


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

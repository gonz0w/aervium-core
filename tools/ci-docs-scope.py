#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Select a closed docs scope; never grants executor or publication authority."""
import argparse
import hashlib
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Fixed retained inventory; upstream identity is reviewed independently before merge.
PAYLOAD_PATHS = (
    'LICENSE',
    'METHOD.md',
    'docs/reference/documentation.md',
    'docs/reference/extensions.md',
    'docs/reference/verification.md',
    'docs/reference/workflow.md',
    'profiles/codex.md',
    'profiles/github.md',
    'profiles/strict-test-first.md',
)
DOC_PATHS = frozenset({'.agent-temper/' + name for name in PAYLOAD_PATHS} | {
    '.agent-temper/SOURCE.md', '.agent-temper/SHA256SUMS',
    'README.md', 'AGENTS.md', 'PROJECT.md', 'CONTRIBUTING.md',
    'docs/policy/execution.md', 'docs/policy/verification.md',
    'tools/temper/SOURCE.md',
})
SHA = re.compile(r'[0-9a-f]{40}')


def git(args, *, root=ROOT):
    return subprocess.check_output(['git', *args], cwd=root, timeout=15)


def source_identity(root, expected, run=git):
    if not SHA.fullmatch(expected) or run(['rev-parse', 'HEAD'], root=root).decode().strip() != expected:
        raise ValueError('checkout does not match the event source commit')
    status = run(['status', '--porcelain', '-z', '--untracked-files=all'], root=root)
    # The existing cache attachment creates this one untracked directory link.
    # Its trust/admission is separate; all candidate source must remain clean.
    entries = [entry for entry in status.split(b'\0') if entry]
    if entries == [b'?? .tools'] and (root / '.tools').is_symlink() and (root / '.tools').is_dir():
        entries = []
    if entries:
        raise ValueError('checkout changed or contains untracked inputs')


def raw_scope(raw):
    """Accept only complete, unique regular-file add/modify records."""
    try:
        fields = raw.decode('utf-8').split('\0')
        if not raw or fields[-1] or len(fields) % 2 != 1:
            return 'full'
        seen = set()
        for metadata, name in zip(fields[:-1:2], fields[1:-1:2]):
            match = re.fullmatch(r':(000000|100644) 100644 ([0-9a-f]{40}) ([0-9a-f]{40}) ([AM])', metadata)
            if (not match or (match[4] == 'A') != (match[1] == '000000') or
                    (match[4] == 'A') != (match[2] == '0' * 40) or match[3] == '0' * 40 or
                    name not in DOC_PATHS or name in seen):
                return 'full'
            seen.add(name)
        return 'docs' if seen else 'full'
    except UnicodeError:
        return 'full'


def select(root, event, base, head, expected, base_ref, run=git):
    source_identity(root, expected, run)
    if event != 'pull_request' or base_ref != 'main' or not all(SHA.fullmatch(x) for x in (base, head)):
        return 'full'
    if run(['rev-parse', 'refs/remotes/origin/main'], root=root).decode().strip() != base:
        return 'full'
    for revision in (base, head, expected):
        if run(['cat-file', '-t', revision], root=root).strip() != b'commit':
            return 'full'
    # GitHub's synthetic merge remains the executed source for every full run.
    # Only its exact event parents admit docs classification of its whole tree.
    parents = run(['rev-list', '--parents', '-n', '1', expected], root=root).decode().split()
    if parents != [expected, base, head]:
        return 'full'
    for parent in (base, head):
        try:
            run(['merge-base', '--is-ancestor', parent, expected], root=root)
        except subprocess.CalledProcessError:
            return 'full'
    raw = run(['diff', '--raw', '--no-abbrev', '--no-renames', '-z', base, expected, '--'], root=root)
    return raw_scope(raw)


def verify_bundle(root):
    """Check structure and manifest consistency only, never source admission.

    Every pin update still needs trusted immutable-export comparison of all nine
    payloads, revision/tree confirmation, semantic review and separate final review
    before merge. Self-consistent hashes cannot establish those requirements.
    """
    bundle = root / '.agent-temper'
    expected = set(PAYLOAD_PATHS) | {'SOURCE.md', 'SHA256SUMS'}
    expected_dirs = {'.', 'docs', 'docs/reference', 'profiles'}
    actual, directories = {}, set()
    for path in [bundle, *bundle.rglob('*')]:
        mode = path.lstat().st_mode
        name = path.relative_to(bundle).as_posix()
        if stat.S_ISDIR(mode):
            directories.add(name)
        elif stat.S_ISREG(mode) and not mode & 0o111:
            actual[name] = path.read_bytes()
        else:
            raise ValueError('unsupported retained entry type or mode')
    if set(actual) != expected or directories != expected_dirs:
        raise ValueError('unexpected retained inventory')
    source = actual['SOURCE.md'].decode('utf-8')
    provenance = {}
    for label in ('Revision', 'Tree'):
        lines = [line for line in source.splitlines() if line.startswith(label + ':')]
        match = re.fullmatch(label + r': `([0-9a-f]{40})`', lines[0]) if len(lines) == 1 else None
        if not match:
            raise ValueError('invalid or duplicate source revision/tree')
        provenance[label] = match[1]
    if [line for line in source.splitlines() if line.startswith('Repository:')] != ['Repository: https://github.com/gonz0w/agent-temper']:
        raise ValueError('unexpected upstream repository')
    urls = [line for line in source.splitlines() if line.startswith('Source:')]
    if urls and urls != ['Source: https://github.com/gonz0w/agent-temper/tree/' + provenance['Revision']]:
        raise ValueError('unexpected source URL')
    manifest = {}
    for line in actual['SHA256SUMS'].decode('utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (.+)', line)
        if not match or match[2] in manifest or match[2] not in expected - {'SHA256SUMS'}:
            raise ValueError('invalid retained manifest')
        manifest[match[2]] = match[1]
    if set(manifest) != expected - {'SHA256SUMS'}:
        raise ValueError('incomplete retained manifest')
    for name, digest in manifest.items():
        if hashlib.sha256(actual[name]).hexdigest() != digest:
            raise ValueError('retained manifest mismatch: ' + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-source', action='store_true')
    args = parser.parse_args()
    expected = os.environ.get('CI_EXPECTED_SHA', '')
    if args.verify_source:
        source_identity(ROOT, expected)
        if '.'.join(map(str, sys.version_info[:3])) != (ROOT / '.python-version').read_text().strip():
            raise ValueError('the existing pinned Python is required')
        verify_bundle(ROOT)
        print('Bundle structure and manifest consistency only; no source authentication or policy admission. Runtime and authority remain unverified.')
    else:
        print(select(ROOT, os.environ.get('CI_EVENT', ''), os.environ.get('BASE_SHA', ''),
                     os.environ.get('HEAD_SHA', ''), expected, os.environ.get('CI_BASE_REF', '')))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
        print('Documentation scope refused: ' + str(exc), file=sys.stderr)
        sys.exit(1)

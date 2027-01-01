#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Select a closed docs scope; never grants executor or publication authority."""
import argparse
import datetime
import json
import hashlib
import os
import re
import stat
import subprocess
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Fixed retained inventory; upstream identity is reviewed independently before merge.
PAYLOAD_PATHS = (
    'LICENSE',
    'METHOD.md',
    'docs/reference/artifact-lifecycle.md',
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
DOC_PAIR = frozenset({'docs/architecture/baseline.md', 'docs/milestones/ROADMAP.md'})
SHA = re.compile(r'[0-9a-f]{40}')


def bootstrap_binding(raw, repository, event, base, head, base_ref, now=None):
    """Validate external metadata only; owner approval and review are external."""
    if raw == '':
        return None
    if type(raw) is not str or len(raw.encode('utf-8')) > 4096:
        raise ValueError('invalid bootstrap size/type')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate bootstrap key')
            result[key] = value
        return result
    try:
        binding = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError) as error:
        raise ValueError('invalid bootstrap JSON') from error
    keys = {'schema', 'repository', 'head', 'base', 'tree', 'issued_at', 'expires_at', 'review_reference', 'activation_reference', 'nonce'}
    if (type(binding) is not dict or set(binding) != keys or
            type(binding['schema']) is not int or binding['schema'] != 1 or
            any(type(binding[key]) is not str for key in keys - {'schema'})):
        raise ValueError('invalid bootstrap schema')
    repositories = {'gonz0w/arxwall-core', 'gonz0w/arxwall-console', 'gonz0w/arxwall-conformance',
                    'gonz0w/aervium-core', 'gonz0w/aervium-console', 'gonz0w/aervium-conformance'}
    if (repository not in repositories or binding['repository'] != repository or
            event != 'pull_request' or base_ref != 'main' or
            binding['base'] != base or binding['head'] != head or
            any(not re.fullmatch(r'[0-9a-f]{40}', binding[key]) for key in ('head', 'base', 'tree'))):
        raise ValueError('bootstrap event/source/repository mismatch')
    reference = r'https://github\.com/' + re.escape(repository) + r'/issues/[1-9][0-9]*#issuecomment-[1-9][0-9]*'
    central = r'https://github\.com/gonz0w/agent-temper/issues/41#issuecomment-[1-9][0-9]*'
    if not (re.fullmatch(reference, binding['review_reference']) or re.fullmatch(central, binding['review_reference'])):
        raise ValueError('invalid bootstrap review reference')
    if (not re.fullmatch(r'https://api\.github\.com/repos/gonz0w/agent-temper/issues/comments/[1-9][0-9]*', binding['activation_reference']) or
            not re.fullmatch(r'[0-9a-f]{64}', binding['nonce'])):
        raise ValueError('invalid activation reference or nonce')
    times = []
    for key in ('issued_at', 'expires_at'):
        if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', binding[key]):
            raise ValueError('invalid bootstrap timestamp')
        times.append(datetime.datetime.fromisoformat(binding[key][:-1] + '+00:00'))
    issued, expires = times
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if not (issued <= now < expires and datetime.timedelta(0) < expires - issued <= datetime.timedelta(hours=1)):
        raise ValueError('bootstrap expired, future-issued or over one hour')
    return binding


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError) as error:
        raise ValueError('invalid JSON') from error


def fetch_bootstrap_ledger(url):
    """Read one fixed public owner-control comment; never send a credential."""
    if not re.fullmatch(r'https://api\.github\.com/repos/gonz0w/agent-temper/issues/comments/[1-9][0-9]*', url):
        raise ValueError('invalid activation endpoint')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise ValueError('activation redirect refused')
    request = urllib.request.Request(url, headers={'Accept': 'application/vnd.github+json',
        'User-Agent': 'temper-finite-source-bootstrap', 'X-GitHub-Api-Version': '2022-11-28'})
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=5) as response:
            raw = response.read(32769)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise ValueError('activation API refused') from error
    if len(raw) > 32768:
        raise ValueError('oversized activation response')
    return strict_json(raw)


class PendingBootstrap(ValueError):
    pass


def bootstrap_permit(binding, run_id, attempt, job, *, wait=False):
    """Require one owner-recorded actual run, not merely a valid TTL."""
    if binding is None:
        return
    if not re.fullmatch(r'[1-9][0-9]{0,19}', run_id) or attempt != '1' or job not in ('hygiene', 'pr-title', 'dco'):
        raise ValueError('unexpected run ID, replayed attempt or job')
    deadline = time.monotonic() + (40 if wait else 0)
    while True:
        if datetime.datetime.now(datetime.timezone.utc) + (datetime.timedelta(minutes=11 if job == 'hygiene' else 6) if wait else datetime.timedelta()) >= datetime.datetime.fromisoformat(binding['expires_at'][:-1] + '+00:00'):
            raise ValueError('bootstrap expired or insufficient first-entry time')
        try:
            response = fetch_bootstrap_ledger(binding['activation_reference'])
            if response is None:
                raise PendingBootstrap('activation comment is not present')
            if (type(response) is not dict or type(response.get('user')) is not dict or
                    response['user'].get('login') != 'gonz0w' or
                    response.get('issue_url') != 'https://api.github.com/repos/gonz0w/agent-temper/issues/41' or
                    type(response.get('body')) is not str or len(response['body'].encode()) > 16384):
                raise ValueError('activation author, issue or body refused')
            ledger = strict_json(response['body'])
            if (type(ledger) is not dict or set(ledger) != {'schema', 'status', 'nonce', 'grants'} or
                    type(ledger['schema']) is not int or ledger['schema'] != 1 or
                    ledger['nonce'] != binding['nonce'] or ledger['status'] not in ('pending', 'active', 'revoked') or
                    type(ledger['grants']) is not dict or len(ledger['grants']) > 6):
                raise ValueError('invalid activation ledger')
            allowed = {'gonz0w/arxwall-core', 'gonz0w/arxwall-console', 'gonz0w/arxwall-conformance',
                       'gonz0w/aervium-core', 'gonz0w/aervium-console', 'gonz0w/aervium-conformance'}
            if not set(ledger['grants']) <= allowed or ledger['status'] == 'revoked':
                raise ValueError('revoked or unexpected ledger repository')
            if ledger['status'] == 'pending':
                if ledger['grants']:
                    raise ValueError('pending ledger has grants')
                raise PendingBootstrap('activation remains pending')
            grant_keys = {'head', 'base', 'tree', 'issued_at', 'expires_at', 'review_reference', 'run_id', 'attempt', 'jobs'}
            for candidate in ledger['grants'].values():
                if (type(candidate) is not dict or set(candidate) != grant_keys or
                        any(type(candidate[key]) is not str for key in grant_keys - {'attempt', 'jobs'}) or
                        any(not re.fullmatch(r'[0-9a-f]{40}', candidate[key]) for key in ('head', 'base', 'tree')) or
                        not re.fullmatch(r'[1-9][0-9]{0,19}', candidate['run_id']) or
                        type(candidate['attempt']) is not int or candidate['attempt'] != 1 or
                        candidate['jobs'] != ['hygiene', 'pr-title', 'dco']):
                    raise ValueError('malformed ledger grant')
            if binding['repository'] not in ledger['grants']:
                raise PendingBootstrap('run permit is not present')
            grant = ledger['grants'][binding['repository']]
            keys = {'head', 'base', 'tree', 'issued_at', 'expires_at', 'review_reference', 'run_id', 'attempt', 'jobs'}
            if (type(grant) is not dict or set(grant) != keys or
                    any(grant[key] != binding[key] for key in keys - {'run_id', 'attempt', 'jobs'}) or
                    grant['run_id'] != run_id or type(grant['run_id']) is not str or
                    type(grant['attempt']) is not int or grant['attempt'] != 1 or
                    grant['jobs'] != ['hygiene', 'pr-title', 'dco']):
                raise ValueError('activation source, window, run ID, attempt or jobs mismatch')
            if datetime.datetime.now(datetime.timezone.utc) + (datetime.timedelta(minutes=11 if job == 'hygiene' else 6) if wait else datetime.timedelta()) >= datetime.datetime.fromisoformat(binding['expires_at'][:-1] + '+00:00'):
                raise ValueError('bootstrap expired or insufficient first-entry time after read')
            return
        except PendingBootstrap:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(2, remaining))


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


def raw_scope(raw, *, pair_only=False):
    """Accept only complete, unique regular-file add/modify records."""
    try:
        fields = raw.decode('utf-8').split('\0')
        if not raw or fields[-1] or len(fields) % 2 != 1:
            return 'full'
        allowed = DOC_PAIR if pair_only else DOC_PATHS
        seen = set()
        for metadata, name in zip(fields[:-1:2], fields[1:-1:2]):
            match = re.fullmatch(r':(000000|100644) 100644 ([0-9a-f]{40}) ([0-9a-f]{40}) ([AM])', metadata)
            if (not match or (match[4] == 'A') != (match[1] == '000000') or
                    (match[4] == 'A') != (match[2] == '0' * 40) or match[3] == '0' * 40 or
                    name not in allowed or name in seen or (pair_only and match[4] != 'M')):
                return 'full'
            seen.add(name)
        if pair_only and seen != DOC_PAIR:
            return 'full'
        return 'docs' if seen else 'full'
    except UnicodeError:
        return 'full'


def select(root, event, base, head, expected, base_ref, run=git):
    binding = bootstrap_binding(os.environ.get('TEMPER_CI_BOOTSTRAP', ''),
                                os.environ.get('CI_REPOSITORY', ''), event, base, head, base_ref)
    bootstrap_permit(binding, os.environ.get('CI_RUN_ID', ''), os.environ.get('CI_RUN_ATTEMPT', ''), os.environ.get('CI_JOB', ''))
    def full(reason):
        if binding:
            raise ValueError('active bootstrap refused: ' + reason)
        return 'full'
    source_identity(root, expected, run)
    if event != 'pull_request' or base_ref != 'main' or not all(SHA.fullmatch(x) for x in (base, head)):
        return full('event, source object, topology or fetched base mismatch')
    if run(['rev-parse', 'refs/remotes/origin/main'], root=root).decode().strip() != base:
        return full('event, source object, topology or fetched base mismatch')
    for revision in (base, head, expected):
        if run(['cat-file', '-t', revision], root=root).strip() != b'commit':
            return full('event, source object, topology or fetched base mismatch')
    # GitHub's synthetic merge remains the executed source for every full run.
    # Only its exact event parents admit docs classification of its whole tree.
    parents = run(['rev-list', '--parents', '-n', '1', expected], root=root).decode().split()
    if parents != [expected, base, head]:
        return full('event, source object, topology or fetched base mismatch')
    for parent in (base, head):
        try:
            run(['merge-base', '--is-ancestor', parent, expected], root=root)
        except subprocess.CalledProcessError:
            return full('event, source object, topology or fetched base mismatch')
    if binding:
        actual_tree = run(['rev-parse', expected + '^{tree}'], root=root).decode().strip()
        if actual_tree != binding['tree']:
            raise ValueError('active bootstrap merged tree mismatch')
        return 'bootstrap'
    raw = run(['diff', '--raw', '--no-abbrev', '--no-renames', '-z', base, expected, '--'], root=root)
    return raw_scope(raw, pair_only=os.environ.get('CI_DOCS_PAIR') == 'true')


def verify_bundle(root):
    """Check structure and manifest consistency only, never source admission.

    Every pin update still needs trusted immutable-export comparison of all ten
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
        if os.environ.get('TEMPER_CI_BOOTSTRAP', ''):
            if select(ROOT, os.environ.get('CI_EVENT', ''), os.environ.get('BASE_SHA', ''),
                      os.environ.get('HEAD_SHA', ''), expected, os.environ.get('CI_BASE_REF', '')) != 'bootstrap':
                raise ValueError('bootstrap verification requires its external binding')
        else:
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

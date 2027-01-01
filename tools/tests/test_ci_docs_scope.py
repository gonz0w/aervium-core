# SPDX-License-Identifier: BSD-3-Clause
"""Check docs routing against real workflow source and inert Git records."""
import importlib.util
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
FULL = "steps.docs_scope.outputs.scope == 'full'"


def workflow():
    return yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())


class WorkflowTests(unittest.TestCase):
    def test_foundation_runs_only_for_pr_and_explicit_checkpoint(self):
        foundation = workflow()
        self.assertEqual(foundation.get('on', foundation.get(True)),
                         {'pull_request': None, 'workflow_dispatch': None})
        hygiene = foundation['jobs']['hygiene']
        self.assertNotIn('if', hygiene)
        full, = [step for step in hygiene['steps'] if step.get('run') == 'make monorepo-full']
        self.assertEqual(full['if'], FULL)

    def test_main_audit_is_independent_of_pr_routing(self):
        audit = yaml.safe_load((ROOT / '.github/workflows/source-audit.yml').read_text())
        self.assertEqual(audit.get('on', audit.get(True)), {'push': {'branches': ['main']}})
        job = audit['jobs']['audit']
        self.assertEqual(job['runs-on'], 'ubuntu-24.04')
        self.assertNotIn('if', job)
        self.assertTrue(job['steps'])
        for step in job['steps']:
            self.assertNotIn('if', step)
        self.assertNotIn('AERVIUM_HOSTED_SOURCE', str(audit))

    def test_full_checks_keep_synthetic_merge_checkout(self):
        checkout = next(step for step in workflow()['jobs']['hygiene']['steps']
                        if step.get('uses', '').startswith('actions/checkout@'))
        self.assertNotIn('ref', checkout['with'],
                         'full checks must retain GitHub synthetic merge checkout')

    def test_docs_route_excludes_composites(self):
        steps = workflow()['jobs']['hygiene']['steps']
        composites = [step for step in steps if step.get('run', '').startswith(
            ('make tools', 'make go-', 'make check lint test', 'make monorepo-full'))]
        self.assertTrue(composites, 'keep the original full branch')
        for step in composites:
            with self.subTest(step=step['name']):
                self.assertIn(FULL, step.get('if', ''),
                              'documentation must not execute the full composite')

    def test_selection_precedes_cache_and_bootstrap_and_binds_checkout(self):
        steps = workflow()['jobs']['hygiene']['steps']
        index = next(i for i, step in enumerate(steps) if step.get('id') == 'docs_scope')
        self.assertLess(index, next(i for i, step in enumerate(steps) if 'tools/ci-cache.py' in step.get('run', '')))
        checkout = next(step for step in steps if step.get('uses', '').startswith('actions/checkout@'))
        self.assertNotIn('ref', checkout['with'])
        selected = steps[index]
        self.assertIn('case "$task_scope" in', selected['run'])
        self.assertIn('docs|full|bootstrap)', selected['run'])
        self.assertIn('exit 1', selected['run'])
        self.assertEqual(selected['env']['CI_EXPECTED_SHA'], '${{ github.sha }}')
        docs = [step for step in steps if step.get('if') == "steps.docs_scope.outputs.scope == 'docs'"]
        self.assertEqual(len(docs), 1)
        self.assertIn('make monorepo-source', docs[0]['run'])
        self.assertEqual(docs[0]['run'].count('--verify-source'), 2)
        self.assertNotIn('make tools', docs[0]['run'])
        self.assertNotIn('make test', docs[0]['run'])
        self.assertNotIn('go-', docs[0]['run'])
        self.assertEqual({job['name'] for job in workflow()['jobs'].values()}, {'repo-hygiene', 'pr-title', 'dco'})
        self.assertNotIn('if', workflow()['jobs']['hygiene'])


    def test_selector_errors_and_unknown_output_never_select_docs(self):
        import os
        import sys
        import tempfile
        step = next(step for step in workflow()['jobs']['hygiene']['steps']
                    if step.get('id') == 'docs_scope')
        with tempfile.TemporaryDirectory(prefix='ci-docs-shell-') as name:
            root = Path(name)
            (root / 'tools').mkdir()
            script = root / 'tools/ci-docs-scope.py'
            output = root / 'output'
            for source, expected in (("raise SystemExit(1)", None),
                                     ("print('unknown')", None),
                                     ("print('docs')", 'docs'), ("print('full')", 'full')):
                script.write_text(source)
                output.write_text('')
                result = subprocess.run(['sh', '-c', step['run']], cwd=root,
                                        env={**os.environ, 'HOSTED_SOURCE': 'false', 'GITHUB_OUTPUT': str(output),
                                             'PATH': str(Path(sys.executable).parent) + os.pathsep + os.environ['PATH']},
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode == 0, expected is not None)
                self.assertEqual(output.read_text(), '' if expected is None else 'scope=' + expected + '\n')

class ScopeTests(unittest.TestCase):
    def setUp(self):
        import os
        from unittest import mock
        clean = mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': '', 'CI_REPOSITORY': ''})
        clean.start()
        self.addCleanup(clean.stop)

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('ci_docs_scope', ROOT / 'tools/ci-docs-scope.py')
        cls.scope = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.scope)

    def record(self, path='README.md', status='M', old='100644', new='100644'):
        return (f':{old} {new} ' + ('0' if status == 'A' else 'a') * 40 + ' ' + 'b' * 40 + f' {status}\0{path}\0').encode()

    def test_current_template_has_exact_lifecycle_inventory(self):
        self.assertIn('docs/reference/artifact-lifecycle.md', self.scope.PAYLOAD_PATHS)
        self.assertEqual(len(self.scope.PAYLOAD_PATHS), 10)
        self.assertEqual(self.scope.raw_scope(self.record(
            '.agent-temper/docs/reference/artifact-lifecycle.md')), 'docs')
        self.assertEqual(self.scope.raw_scope(self.record('tools/ci-docs-scope.py')), 'full')
        for prefix in ('console/', 'conformance/'):
            self.assertEqual(self.scope.raw_scope(self.record(
                prefix + '.agent-temper/docs/reference/artifact-lifecycle.md')), 'full')

    def test_exact_docs_paths_and_regular_additions(self):
        for name in self.scope.DOC_PATHS:
            self.assertEqual(self.scope.raw_scope(self.record(name)), 'docs', name)
        self.assertEqual(self.scope.raw_scope(self.record(status='A', old='000000')), 'docs')

    def test_unsafe_unknown_mixed_and_executable_inputs_are_full(self):
        for name in ('console/README.md', 'conformance/README.md', 'console/docs/policy/verification.md',
                     'conformance/.agent-temper/METHOD.md', 'console/tools/check-repo.py', 'docs/new.md', 'docs/evidence.json', 'tools/new.md', 'tools/temper/check_policy.py',
                     'tools/ci-docs-scope.py', 'tools/tests/test_ci_docs_scope.py',
                     '.github/workflows/repository.yml', 'policy.toml', '.codex/agents/temper_product.toml',
                     'go.mod', 'internal/new.go', '../README.md', '/README.md', 'docs//policy/verification.md'):
            self.assertEqual(self.scope.raw_scope(self.record(name)), 'full', name)
            self.assertEqual(self.scope.raw_scope(self.record() + self.record(name)), 'full', name)
        for raw in (b'', b'bad', b'\xff\0', self.record()[:-1], self.record() + self.record(),
                    self.record(status='D', new='000000'), self.record(status='R100'),
                    self.record(old='100755'), self.record(new='100755'), self.record(new='120000'),
                    self.record(new='160000'), self.record('README.md\nunsafe')):
            self.assertEqual(self.scope.raw_scope(raw), 'full', repr(raw))

    def test_bound_pair_requires_both_regular_modifications_only(self):
        first = 'docs/architecture/baseline.md'
        second = 'docs/milestones/ROADMAP.md'
        pair = self.record(first) + self.record(second)
        self.assertEqual(self.scope.raw_scope(pair), 'full')
        self.assertEqual(self.scope.raw_scope(pair, pair_only=True), 'docs')
        for raw in (b'', self.record(), self.record(first), pair + self.record(),
                    pair + self.record('tools/ci-docs-scope.py'), pair[:-1],
                    self.record(first) * 2, self.record(first) + self.record('console/' + second),
                    self.record(first) + self.record(second, status='A', old='000000'),
                    self.record(first) + self.record(second, new='100755'),
                    self.record(first) + self.record(second, new='120000'),
                    self.record(first) + self.record(second, status='D', new='000000')):
            with self.subTest(raw=raw):
                self.assertEqual(self.scope.raw_scope(raw, pair_only=True), 'full')

    def test_bound_runner_stops_before_cache_on_wrong_scope(self):
        import os
        import tempfile
        step = next(step for step in workflow()['jobs']['hygiene']['steps']
                    if step.get('id') == 'docs_scope')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'tools').mkdir()
            output = root / 'output'
            for scope in ('full', 'bootstrap', 'docs'):
                (root / 'tools/ci-docs-scope.py').write_text(f'print("{scope}")')
                output.write_text('')
                result = subprocess.run(['sh', '-e', '-c', step['run']], cwd=root,
                                        env={**os.environ, 'HOSTED_SOURCE': 'false', 'GITHUB_OUTPUT': str(output),
                                             'CI_DOCS_PAIR': 'true'}, timeout=10,
                                        capture_output=True)
                self.assertEqual(result.returncode == 0, scope == 'docs')
                self.assertEqual(output.read_text(), 'scope=docs\n' if scope == 'docs' else '')

    def test_event_identity_and_range_refusal(self):
        base, head, merge = 'a' * 40, 'b' * 40, 'c' * 40
        calls = []
        def run(args, **kwargs):
            calls.append(args)
            value = b''
            if args[:2] == ['rev-parse', 'HEAD']: value = (merge + '\n').encode()
            elif args[:2] == ['rev-parse', 'refs/remotes/origin/main']: value = (base + '\n').encode()
            elif args[0] == 'cat-file': value = b'commit\n'
            elif args[0] == 'rev-list': value = (' '.join((merge, base, head)) + '\n').encode()
            elif args[0] == 'diff': value = self.record()
            return value
        self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', run), 'docs')
        import os
        from unittest.mock import patch

        def pair(args, **kwargs):
            if args[0] == 'diff':
                return self.record('docs/architecture/baseline.md') + self.record('docs/milestones/ROADMAP.md')
            return run(args, **kwargs)

        self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', pair), 'full')
        with patch.dict(os.environ, {'CI_DOCS_PAIR': 'true'}):
            self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', pair), 'docs')
            self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', run), 'full')
            self.assertEqual(self.scope.select(ROOT, 'push', base, head, merge, 'main', pair), 'full')
        for event in ('push', 'workflow_dispatch', 'unknown'):
            self.assertEqual(self.scope.select(ROOT, event, base, head, merge, 'main', run), 'full')
        self.assertEqual(self.scope.select(ROOT, 'pull_request', 'bad', head, merge, 'main', run), 'full')
        self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'other', run), 'full')
        with self.assertRaises(ValueError):
            self.scope.select(ROOT, 'pull_request', base, head, head, 'main', run)
        for parents in ((merge, head, base), (merge, base), (merge, base, 'd' * 40),
                        (merge, base, head, 'd' * 40)):
            def topology(args, **kwargs):
                return ' '.join(parents).encode() if args[0] == 'rev-list' else run(args, **kwargs)
            self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', topology), 'full')
        def changed_merge(args, **kwargs):
            if args[0] == 'diff':
                self.assertEqual(args[-2], merge, 'classify the executed merge tree, not only the PR head')
                return self.record('.github/workflows/repository.yml')
            return run(args, **kwargs)
        self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', changed_merge), 'full')
        def stale(args, **kwargs):
            if args[:2] == ['rev-parse', 'refs/remotes/origin/main']: return ('d' * 40).encode()
            return run(args, **kwargs)
        self.assertEqual(self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', stale), 'full')
        def dirty(args, **kwargs):
            return b' M README.md\0' if args[0] == 'status' else run(args, **kwargs)
        with self.assertRaises(ValueError):
            self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', dirty)
        def failure(args, **kwargs): raise subprocess.CalledProcessError(1, args)
        with self.assertRaises(subprocess.CalledProcessError):
            self.scope.select(ROOT, 'pull_request', base, head, merge, 'main', failure)
        self.assertTrue(any('--raw' in command and '--no-renames' in command for command in calls))

    def test_bundle_consistency_rejects_unrehashed_changes_and_inventory(self):
        import tempfile
        import shutil
        with tempfile.TemporaryDirectory(prefix='ci-docs-source-') as name:
            root = Path(name)
            shutil.copytree(ROOT / '.agent-temper', root / '.agent-temper')
            self.scope.verify_bundle(root)
            path = root / '.agent-temper/METHOD.md'
            path.write_bytes(path.read_bytes() + b'fictional change\n')
            with self.assertRaises(ValueError): self.scope.verify_bundle(root)
            manifest = root / '.agent-temper/SHA256SUMS'
            import hashlib
            manifest.write_text(''.join(
                hashlib.sha256((root / '.agent-temper' / line[66:]).read_bytes()).hexdigest() + line[64:] + '\n'
                for line in manifest.read_text().splitlines()))
            # Consistency is not authentication: the independent merge review
            # must still compare these changed payload bytes with trusted source.
            self.scope.verify_bundle(root)
            shutil.copyfile(ROOT / '.agent-temper/METHOD.md', path)
            shutil.copyfile(ROOT / '.agent-temper/SHA256SUMS', manifest)
            (root / '.agent-temper/extra.md').write_text('fictional\n')
            with self.assertRaises(ValueError): self.scope.verify_bundle(root)
            (root / '.agent-temper/extra.md').unlink()
            source = root / '.agent-temper/SOURCE.md'
            import re
            old_revision = re.search(r'(?m)^Revision: `([0-9a-f]{40})`$', source.read_text())[1]
            source.write_text(source.read_text().replace(old_revision, 'f' * 40))
            with self.assertRaises(ValueError): self.scope.verify_bundle(root)
            shutil.copyfile(ROOT / '.agent-temper/SOURCE.md', source)
            path.chmod(0o755)
            with self.assertRaises(ValueError): self.scope.verify_bundle(root)
            path.chmod(0o644)
            (root / '.agent-temper/empty').mkdir()
            with self.assertRaises(ValueError): self.scope.verify_bundle(root)
            (root / '.agent-temper/empty').rmdir()
            path.unlink()
            path.symlink_to(ROOT / '.agent-temper/METHOD.md')
            with self.assertRaises(ValueError): self.scope.verify_bundle(root)


    def test_malformed_or_duplicate_provenance_rejected_after_rehash(self):
        import hashlib
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ci-docs-provenance-') as name:
            root = Path(name)
            shutil.copytree(ROOT / '.agent-temper', root / '.agent-temper')
            source = root / '.agent-temper/SOURCE.md'
            original = source.read_text()
            manifest = root / '.agent-temper/SHA256SUMS'
            for extra in ('Revision: `main`', 'Tree: `unknown`',
                          'Repository: https://example.invalid/other',
                          'Source: https://example.invalid/other',
                          'Source: https://github.com/gonz0w/agent-temper/tree/' + '0' * 40):
                source.write_text(original + '\n' + extra + '\n')
                manifest.write_text(''.join(
                    hashlib.sha256((root / '.agent-temper' / line[66:]).read_bytes()).hexdigest() + line[64:] + '\n'
                    for line in manifest.read_text().splitlines()))
                with self.assertRaises(ValueError):
                    self.scope.verify_bundle(root)

    def test_real_git_merge_scope_and_identity(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ci-docs-git-') as directory:
            for kind, expected_scope in (('docs', 'docs'), ('workflow', 'full'), ('mixed', 'full')):
                with self.subTest(kind=kind):
                    root = Path(directory) / kind
                    root.mkdir()
                    env = {**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                           'GIT_AUTHOR_NAME': 'Fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
                           'GIT_COMMITTER_NAME': 'Fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid'}
                    def git(*args):
                        return subprocess.check_output(['git', '-c', 'commit.gpgsign=false',
                            '-c', 'core.hooksPath=' + os.devnull, '-c', 'maintenance.auto=false',
                            '-c', 'gc.auto=0', *args], cwd=root, env=env, stderr=subprocess.DEVNULL).decode().strip()
                    git('init', '-q', '-b', 'main')
                    git('config', 'maintenance.auto', 'false')
                    git('config', 'gc.auto', '0')
                    (root / 'README.md').write_text('Fictional baseline\n')
                    git('add', 'README.md')
                    git('commit', '-qm', 'test: fictional baseline')
                    base = git('rev-parse', 'HEAD')
                    git('update-ref', 'refs/remotes/origin/main', base)
                    git('checkout', '-qb', 'candidate')
                    if kind in ('docs', 'mixed'):
                        (root / 'AGENTS.md').write_text('Fictional documentation\n')
                    if kind in ('workflow', 'mixed'):
                        path = root / '.github/workflows/repository.yml'
                        path.parent.mkdir(parents=True)
                        path.write_text('Fictional workflow source\n')
                    git('add', '.')
                    git('commit', '-qm', 'test: fictional candidate')
                    head = git('rev-parse', 'HEAD')
                    git('checkout', '-q', 'main')
                    git('merge', '--no-ff', '--no-edit', 'candidate')
                    merge = git('rev-parse', 'HEAD')
                    self.assertEqual(git('rev-list', '--parents', '-n', '1', merge).split(), [merge, base, head])
                    try:
                        actual = self.scope.select(root, 'pull_request', base, head, merge, 'main')
                    except ValueError as error:
                        actual = 'refused: ' + str(error)
                    self.assertEqual(actual, expected_scope)
                    with self.assertRaises(ValueError):
                        self.scope.select(root, 'pull_request', base, head, head, 'main')
                    git('update-ref', 'refs/remotes/origin/main', head)
                    self.assertEqual(self.scope.select(root, 'pull_request', base, head, merge, 'main'), 'full')

    def test_fictional_future_pin_consistency_is_not_authentication(self):
        import hashlib
        import re
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory(prefix='ci-docs-fictional-future-') as name:
            root = Path(name)
            shutil.copytree(ROOT / '.agent-temper', root / '.agent-temper')
            payload = root / '.agent-temper/METHOD.md'
            payload.write_text('Clearly fictional future payload; not authenticated upstream source.\n')
            source = root / '.agent-temper/SOURCE.md'
            text = re.sub(r'(?m)^Revision:.*$', 'Revision: `' + 'f' * 40 + '`', source.read_text())
            text = re.sub(r'(?m)^Tree:.*$', 'Tree: `' + 'e' * 40 + '`', text)
            url = 'Source: https://github.com/gonz0w/agent-temper/tree/' + 'f' * 40
            if any(line.startswith('Source:') for line in text.splitlines()):
                text = re.sub(r'(?m)^Source:.*$', url, text)
            else:
                text += '\n' + url + '\n'
            source.write_text(text)
            manifest = root / '.agent-temper/SHA256SUMS'
            manifest.write_text(''.join(
                hashlib.sha256((root / '.agent-temper' / line[66:]).read_bytes()).hexdigest() + line[64:] + '\n'
                for line in manifest.read_text().splitlines()))
            error = None
            try:
                self.scope.verify_bundle(root)
            except ValueError as exception:
                error = str(exception)
            self.assertIsNone(error, 'structural consistency must not impose a new pin-admission gate: ' + str(error))
class BootstrapTests(unittest.TestCase):
    def setUp(self):
        import os
        from unittest import mock
        clean = mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': '', 'CI_REPOSITORY': '',
            'CI_RUN_ID': '123', 'CI_RUN_ATTEMPT': '1', 'CI_JOB': 'hygiene'})
        clean.start()
        self.addCleanup(clean.stop)
        def response(url):
            import json
            token = json.loads(os.environ.get('TEMPER_CI_BOOTSTRAP') or self.token())
            grant = {key: token[key] for key in ('head', 'base', 'tree', 'issued_at', 'expires_at', 'review_reference')}
            grant.update(run_id='123', attempt=1, jobs=['hygiene', 'pr-title', 'dco'])
            return {'user': {'login': 'gonz0w'},
                'issue_url': 'https://api.github.com/repos/gonz0w/agent-temper/issues/41',
                'body': json.dumps({'schema': 1, 'status': 'active', 'nonce': token['nonce'],
                                   'grants': {token['repository']: grant}})}
        self.ledger_response = response
        http = mock.patch.object(self.scope, 'fetch_bootstrap_ledger', side_effect=response)
        http.start()
        self.addCleanup(http.stop)

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('ci_docs_scope_bootstrap', ROOT / 'tools/ci-docs-scope.py')
        cls.scope = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.scope)

    def token(self):
        import datetime
        import json
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        if hasattr(self, '_token'): return self._token
        self._token = json.dumps({'schema': 1, 'repository': 'gonz0w/arxwall-core',
            'head': 'b' * 40, 'base': 'a' * 40, 'tree': 'd' * 40,
            'issued_at': now.strftime('%Y-%m-%dT%H:%M:%SZ'),
            'expires_at': (now + datetime.timedelta(minutes=30)).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'review_reference': 'https://github.com/gonz0w/arxwall-core/issues/117#issuecomment-1',
            'activation_reference': 'https://api.github.com/repos/gonz0w/agent-temper/issues/comments/1',
            'nonce': 'f' * 64})
        return self._token

    def test_replayed_attempt_never_uses_bootstrap(self):
        import os
        from unittest import mock
        def run(args, **kwargs):
            if args == ['rev-parse', 'HEAD']: return ('c' * 40).encode()
            if args == ['rev-parse', 'refs/remotes/origin/main']: return ('a' * 40).encode()
            if args == ['rev-parse', 'c' * 40 + '^{tree}']: return ('d' * 40).encode()
            if args[0] == 'rev-list': return (' '.join(('c' * 40, 'a' * 40, 'b' * 40))).encode()
            if args[0] == 'cat-file': return b'commit\n'
            return b''
        with mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': self.token(),
                'CI_REPOSITORY': 'gonz0w/arxwall-core', 'CI_RUN_ID': '123',
                'CI_RUN_ATTEMPT': '2', 'CI_JOB': 'hygiene'}):
            with self.assertRaises(ValueError):
                self.scope.select(ROOT, 'pull_request', 'a' * 40, 'b' * 40, 'c' * 40, 'main', run)

    def test_valid_external_binding_selects_only_bound_bootstrap(self):
        import os
        from unittest import mock
        def run(args, **kwargs):
            if args == ['rev-parse', 'HEAD']: return ('c' * 40).encode()
            if args == ['rev-parse', 'refs/remotes/origin/main']: return ('a' * 40).encode()
            if args == ['rev-parse', 'c' * 40 + '^{tree}']: return ('d' * 40).encode()
            if args[0] == 'rev-list': return (' '.join(('c' * 40, 'a' * 40, 'b' * 40))).encode()
            if args[0] == 'cat-file': return b'commit\n'
            if args[0] == 'diff': return (':100644 100644 ' + 'a' * 40 + ' ' + 'b' * 40 + ' M\0.github/workflows/repository.yml\0').encode()
            return b''
        with mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': self.token(), 'CI_REPOSITORY': 'gonz0w/arxwall-core'}):
            self.assertEqual(self.scope.select(ROOT, 'pull_request', 'a' * 40, 'b' * 40,
                                              'c' * 40, 'main', run), 'bootstrap')

    def test_invalid_external_binding_stops_all_jobs_before_checkout(self):
        import os
        for name, job in workflow()['jobs'].items():
            guards = [step for step in job['steps'] if step['name'].startswith(
                ('Require trusted maintainer candidate', 'Validate finite bootstrap metadata'))]
            script = 'set -e\n' + '\n'.join(step['run'] for step in guards)
            result = subprocess.run(['sh', '-c', script], env={**os.environ,
                'TRUSTED_CANDIDATE': 'true', 'TEMPER_CI_BOOTSTRAP': 'invalid'},
                capture_output=True, timeout=10)
            with self.subTest(job=name):
                self.assertNotEqual(result.returncode, 0, 'active invalid binding must stop before checkout')


    def test_strict_external_metadata_and_ttl(self):
        import datetime
        import json
        now = datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc)
        token = json.loads(self.token())
        token['issued_at'] = '2030-01-01T00:00:00Z'
        token['expires_at'] = '2030-01-01T01:00:00Z'
        def validate(raw, repository='gonz0w/arxwall-core', event='pull_request', base='a' * 40,
                     head='b' * 40, base_ref='main'):
            return self.scope.bootstrap_binding(raw, repository, event, base, head, base_ref, now=now)
        self.assertIsNone(validate(''))
        self.assertEqual(validate(json.dumps(token)), token)
        invalid = [' ', 'null', '[]', '{}', self.token()[:-1], 'x' * 4097,
                   json.dumps(token)[:-1] + ', "schema": 1}']
        for key, value in (('schema', True), ('schema', 2), ('head', 'bad'), ('tree', '0' * 39),
                           ('activation_reference', 'https://api.github.com/repos/other/repo/issues/comments/1'),
                           ('activation_reference', 'https://api.github.com/repos/gonz0w/agent-temper/issues/comments/1?x=1'),
                           ('nonce', 'f' * 63), ('repository', 'gonz0w/other'), ('base', 'b' * 40), ('head', 'a' * 40),
                           ('issued_at', '2030-01-01T00:00:01Z'),
                           ('expires_at', '2030-01-01T01:00:01Z'),
                           ('expires_at', '2030-01-01T00:00:00Z'),
                           ('issued_at', '2030-13-01T00:00:00Z'),
                           ('issued_at', '2030-01-01T00:00:00+00:00'),
                           ('review_reference', 'http://github.com/gonz0w/arxwall-core/issues/117#issuecomment-1'),
                           ('review_reference', 'https://github.com/other/repo/issues/1#issuecomment-1')):
            changed = dict(token, **{key: value})
            invalid.append(json.dumps(changed))
        invalid += [json.dumps({key: value for key, value in token.items() if key != 'tree'}),
                    json.dumps(dict(token, enabled=True))]
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(ValueError): validate(raw)
        for args in (('gonz0w/other', 'pull_request', 'a' * 40, 'b' * 40, 'main'),
                     ('gonz0w/arxwall-core', 'push', 'a' * 40, 'b' * 40, 'main'),
                     ('gonz0w/arxwall-core', 'pull_request', 'a' * 40, 'b' * 40, 'other')):
            with self.assertRaises(ValueError): validate(json.dumps(token), *args)
        with self.assertRaises(ValueError):
            self.scope.bootstrap_binding(json.dumps(token), 'gonz0w/arxwall-core', 'pull_request',
                                         'a' * 40, 'b' * 40, 'main', now=now + datetime.timedelta(hours=1))

    def test_owner_run_ledger_rejects_replay_revocation_and_malformed_permits(self):
        import copy
        import json
        from unittest import mock
        token = json.loads(self.token())
        good = self.ledger_response(token['activation_reference'])
        self.scope.bootstrap_permit(token, '123', '1', 'hygiene')
        invalid = [None, {}, dict(good, user={'login': 'other'}), dict(good, issue_url='https://api.github.com/repos/gonz0w/agent-temper/issues/38'), dict(good, body='x' * 16385)]
        ledger = json.loads(good['body'])
        for key, value in (('schema', True), ('status', 'revoked'), ('status', 'unknown'), ('nonce', 'e' * 64), ('grants', [])):
            invalid.append(dict(good, body=json.dumps(dict(ledger, **{key: value}))))
        invalid += [dict(good, body=json.dumps(ledger)[:-1] + ', "schema": 1}'),
                    dict(good, body=json.dumps(dict(ledger, extra=True))),
                    dict(good, body=json.dumps(dict(ledger, grants={}))),
                    dict(good, body=json.dumps(dict(ledger, status='pending')))]
        for key, value in (('run_id', '124'), ('run_id', 123), ('attempt', 2), ('attempt', True),
                           ('jobs', ['hygiene']), ('tree', 'e' * 40), ('head', 'e' * 40),
                           ('base', 'e' * 40), ('issued_at', '2030-01-01T00:00:00Z'),
                           ('review_reference', 'https://github.com/gonz0w/agent-temper/issues/41#issuecomment-2')):
            changed = copy.deepcopy(ledger)
            changed['grants'][token['repository']][key] = value
            invalid.append(dict(good, body=json.dumps(changed)))
        for response in invalid:
            with self.subTest(response=response), mock.patch.object(self.scope, 'fetch_bootstrap_ledger', return_value=response), self.assertRaises(ValueError):
                self.scope.bootstrap_permit(token, '123', '1', 'hygiene')
        for args in (('123', '2', 'hygiene'), ('124', '1', 'hygiene'), ('0', '1', 'hygiene'), ('123', '1', 'unknown')):
            with self.assertRaises(ValueError): self.scope.bootstrap_permit(token, *args)
        # Pending is the sole waitable state. It cannot become an implicit grant.
        pending = dict(good, body=json.dumps(dict(ledger, status='pending', grants={})))
        with mock.patch.object(self.scope, 'fetch_bootstrap_ledger', side_effect=[pending, good]), mock.patch.object(self.scope.time, 'sleep') as sleep:
            self.scope.bootstrap_permit(token, '123', '1', 'dco', wait=True)
            sleep.assert_called_once()
        with mock.patch.object(self.scope, 'fetch_bootstrap_ledger', return_value=pending), mock.patch.object(self.scope.time, 'monotonic', side_effect=[0, 41]), self.assertRaises(ValueError):
            self.scope.bootstrap_permit(token, '123', '1', 'dco', wait=True)
        with mock.patch.object(self.scope, 'fetch_bootstrap_ledger', return_value=invalid[-1]), mock.patch.object(self.scope.time, 'sleep') as sleep, self.assertRaises(ValueError):
            self.scope.bootstrap_permit(token, '123', '1', 'dco', wait=True)
        sleep.assert_not_called()

    def test_first_entry_refuses_window_shorter_than_job_cap_and_cushion(self):
        import datetime
        import json
        import os
        from unittest import mock
        token = json.loads(self.token())
        token['expires_at'] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
        with mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': json.dumps(token)}):
            for job in ('hygiene', 'pr-title', 'dco'):
                with self.subTest(job=job), self.assertRaises(ValueError):
                    self.scope.bootstrap_permit(token, '123', '1', job, wait=True)
            # Later phases use the existing expiry guard, not another job start.
            self.scope.bootstrap_permit(token, '123', '1', 'hygiene', wait=False)

    def test_precheckout_ledger_read_uses_fixed_public_endpoint_without_credentials(self):
        import io
        import json
        import os
        from unittest import mock
        guard = workflow()['jobs']['hygiene']['steps'][0]
        code = '\n'.join(guard['run'].splitlines()[1:-1])
        env = {'TEMPER_CI_BOOTSTRAP': self.token(), 'CI_REPOSITORY': 'gonz0w/arxwall-core',
               'CI_EVENT': 'pull_request', 'BASE_SHA': 'a' * 40, 'HEAD_SHA': 'b' * 40,
               'CI_BASE_REF': 'main', 'CI_RUN_ID': '123', 'CI_RUN_ATTEMPT': '1', 'CI_JOB': 'hygiene'}
        response = json.dumps(self.ledger_response(json.loads(self.token())['activation_reference'])).encode()
        opener = mock.Mock()
        opener.open.side_effect = lambda *args, **kwargs: io.BytesIO(response)
        with mock.patch.dict(os.environ, env), mock.patch('urllib.request.build_opener', return_value=opener):
            exec(compile(code, '<inert mocked first guard>', 'exec'), {})
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, 'https://api.github.com/repos/gonz0w/agent-temper/issues/comments/1')
        self.assertNotIn('Authorization', dict(request.header_items()))
        # The actual inline handler instance is passed to build_opener above;
        # redirects must never widen the fixed public endpoint.
        self.assertIn('raise ValueError(\'activation redirect refused\')', code)
        self.assertEqual(opener.open.call_args.kwargs['timeout'], 5)

    def test_hosted_phases_are_finite_devtools_only_and_recheck_deadline(self):
        jobs = workflow()['jobs']
        steps = jobs['hygiene']['steps']
        python = next(step for step in steps if step['name'] == 'Prepare exact Python for finite hosted bootstrap')
        self.assertEqual(python['uses'], 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0')
        self.assertEqual(python['with'], {'python-version': '3.14.7', 'architecture': 'x64', 'check-latest': False})
        prep = next(step for step in steps if step['name'] == 'Prepare pinned development tools for finite hosted bootstrap')
        selected = next(i for i, step in enumerate(steps) if step.get('id') == 'docs_scope')
        self.assertLess(selected, steps.index(python), 'prove actual merge X before Python downloads')
        self.assertLess(steps.index(python), steps.index(prep))
        self.assertIn('python3 tools/bootstrap-tools.py', prep['run'])
        self.assertEqual(prep['run'].count('--verify-source'), 2)
        for step in (python, prep):
            self.assertEqual(step['if'], "steps.docs_scope.outputs.scope == 'bootstrap'")
            self.assertLessEqual(step['timeout-minutes'], 5)
            for forbidden in ('make tools', 'bootstrap-go', 'go.sh', 'pip install'):
                self.assertNotIn(forbidden, step.get('run', ''))
        for name in ('pr-title', 'dco'):
            self.assertEqual(jobs[name]['steps'][-1]['name'], 'Recheck finite bootstrap deadline')
            self.assertIn('wait=False', jobs[name]['steps'][-1]['run'])
        gate = ' '.join(steps[selected]['env']['CI_DOCS_PAIR'].split())[4:-3]
        self.assertEqual(' '.join(jobs['hygiene']['timeout-minutes'].split()),
                         "${{ vars.AERVIUM_HOSTED_SOURCE == 'v1' && github.event_name == 'pull_request' && vars.TEMPER_CI_BOOTSTRAP == '' && vars.AERVIUM_DOCS_TARGET == '' && vars.AERVIUM_PR393_HEAD == '' && 20 || (vars.TEMPER_CI_BOOTSTRAP != '' || ( " + gate + " )) && 10 || 55 }}")
        self.assertEqual(jobs['pr-title']['timeout-minutes'], 5)
        self.assertEqual(jobs['dco']['timeout-minutes'], 5)

    def test_hosted_isolation_preserves_absent_route(self):
        import json
        label = 'arxwall-local' if ROOT.name.startswith('arxwall') else 'aervium-local'
        old = ['self-hosted', 'macOS', 'ARM64', label]
        for name, job in workflow()['jobs'].items():
            with self.subTest(job=name):
                expression = ' '.join(job['runs-on'].split())
                bootstrap = (
                    "vars.TEMPER_CI_BOOTSTRAP != '' && github.event_name == 'pull_request' && "
                    "github.event.pull_request.head.repo.full_name == github.repository && "
                    "github.event.pull_request.user.login == github.repository_owner && "
                    "github.base_ref == 'main' && github.run_attempt == 1 && "
                    "'[\"ubuntu-24.04\"]' || '" + json.dumps(old, separators=(',', ':')) + "'"
                )
                self.assertTrue(
                    expression.endswith(f'|| ({bootstrap}) ) }}}}'),
                    'the PR-specific route must preserve the complete hosted/local fallback',
                )
                self.assertEqual(job['steps'][0]['name'], 'Validate finite bootstrap metadata')
                cache = [step for step in job['steps'] if 'tools/ci-cache.py' in step.get('run', '')]
                for step in cache:
                    self.assertEqual(step['if'], "env.HOSTED_SOURCE != 'true' && steps.docs_scope.outputs.scope != 'bootstrap'")

    def test_precheckout_guards_match_parser_and_bootstrap_is_bounded(self):
        import ast
        import inspect
        expected = ast.parse(inspect.getsource(self.scope.bootstrap_binding)).body[0]
        for name, job in workflow()['jobs'].items():
            steps = job['steps']
            index = next(i for i, step in enumerate(steps) if step['name'] == 'Validate finite bootstrap metadata')
            self.assertEqual(index, 0, 'active metadata fails before candidate code and tools')
            self.assertEqual(steps[1]['name'], 'Require trusted maintainer candidate')
            guard = steps[index]
            self.assertEqual(guard['env']['TEMPER_CI_BOOTSTRAP'], '${{ vars.TEMPER_CI_BOOTSTRAP }}')
            self.assertEqual(guard['timeout-minutes'], 1)
            code = '\n'.join(guard['run'].splitlines()[1:-1])
            actual = next(node for node in ast.parse(code).body if isinstance(node, ast.FunctionDef))
            self.assertEqual(ast.dump(actual), ast.dump(expected), name)
            helper = ast.parse(inspect.getsource(self.scope))
            shared = {'bootstrap_binding', 'strict_json', 'fetch_bootstrap_ledger', 'PendingBootstrap', 'bootstrap_permit'}
            expected_nodes = {node.name: ast.dump(node) for node in helper.body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in shared}
            actual_nodes = {node.name: ast.dump(node) for node in ast.parse(code).body if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in shared}
            self.assertEqual(actual_nodes, expected_nodes, name)
        steps = workflow()['jobs']['hygiene']['steps']
        bootstrap = next(step for step in steps if step['name'] == 'Finite bootstrap source checks and CI regressions')
        self.assertEqual(bootstrap['timeout-minutes'], 5)
        self.assertIn('make check lint secrets', bootstrap['run'])
        self.assertIn('-m unittest test_ci_docs_scope', bootstrap['run'])
        self.assertIn('full product/native checks NOT RUN', bootstrap['run'])
        self.assertEqual(bootstrap['run'].count('--verify-source'), 2)
        for forbidden in ('make tools', 'make test', 'make go-', 'pip install'):
            self.assertNotIn(forbidden, bootstrap['run'])

    def test_active_invalid_tree_base_and_topology_never_fall_back(self):
        import os
        from unittest import mock
        def run(args, **kwargs):
            if args == ['rev-parse', 'HEAD']: return ('c' * 40).encode()
            if args == ['rev-parse', 'refs/remotes/origin/main']: return ('a' * 40).encode()
            if args == ['rev-parse', 'c' * 40 + '^{tree}']: return ('d' * 40).encode()
            if args[0] == 'rev-list': return (' '.join(('c' * 40, 'a' * 40, 'b' * 40))).encode()
            if args[0] == 'cat-file': return b'commit\n'
            return b''
        for bad_command, bad_output in ((['rev-parse', 'refs/remotes/origin/main'], ('e' * 40).encode()),
                                       (['rev-parse', 'c' * 40 + '^{tree}'], ('e' * 40).encode()),
                                       (['rev-list', '--parents', '-n', '1', 'c' * 40], ('c' * 40).encode()),
                                       (['status', '--porcelain', '-z', '--untracked-files=all'], b' M README.md\0')):
            def changed(args, **kwargs): return bad_output if args == bad_command else run(args, **kwargs)
            with mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': self.token(), 'CI_REPOSITORY': 'gonz0w/arxwall-core'}):
                with self.assertRaises(ValueError):
                    self.scope.select(ROOT, 'pull_request', 'a' * 40, 'b' * 40, 'c' * 40, 'main', changed)

    def test_real_git_bootstrap_binds_actual_merge_tree(self):
        import datetime
        import json
        import os
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory(prefix='ci-bootstrap-git-') as name:
            root = Path(name)
            env = {**os.environ, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                   'GIT_AUTHOR_NAME': 'Fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
                   'GIT_COMMITTER_NAME': 'Fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid'}
            def git(*args):
                return subprocess.check_output(['git', '-c', 'commit.gpgsign=false',
                    '-c', 'core.hooksPath=' + os.devnull, '-c', 'maintenance.auto=false',
                    '-c', 'gc.auto=0', *args], cwd=root, env=env, stderr=subprocess.DEVNULL).decode().strip()
            git('init', '-q', '-b', 'main')
            git('config', 'maintenance.auto', 'false'); git('config', 'gc.auto', '0')
            (root / 'README.md').write_text('Fictional baseline\n')
            git('add', '.'); git('commit', '-qm', 'test: fictional baseline')
            base = git('rev-parse', 'HEAD'); git('update-ref', 'refs/remotes/origin/main', base)
            git('checkout', '-qb', 'candidate')
            path = root / '.github/workflows/repository.yml'; path.parent.mkdir(parents=True)
            path.write_text('Fictional CI change\n')
            git('add', '.'); git('commit', '-qm', 'test: fictional candidate')
            head = git('rev-parse', 'HEAD'); git('checkout', '-q', 'main')
            git('merge', '--no-ff', '--no-edit', 'candidate')
            merge = git('rev-parse', 'HEAD'); tree = git('rev-parse', 'HEAD^{tree}')
            self.assertEqual(self.scope.select(root, 'pull_request', base, head, merge, 'main'), 'full')
            token = json.loads(self.token()); token.update(base=base, head=head, tree=tree)
            with mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': json.dumps(token), 'CI_REPOSITORY': 'gonz0w/arxwall-core'}):
                self.assertEqual(self.scope.select(root, 'pull_request', base, head, merge, 'main'), 'bootstrap')
                with self.assertRaises(ValueError): self.scope.select(root, 'pull_request', base, head, head, 'main')
                git('update-ref', 'refs/remotes/origin/main', head)
                with self.assertRaises(ValueError): self.scope.select(root, 'pull_request', base, head, merge, 'main')
            token['tree'] = '0' * 40; git('update-ref', 'refs/remotes/origin/main', base)
            with mock.patch.dict(os.environ, {'TEMPER_CI_BOOTSTRAP': json.dumps(token), 'CI_REPOSITORY': 'gonz0w/arxwall-core'}):
                with self.assertRaises(ValueError): self.scope.select(root, 'pull_request', base, head, merge, 'main')

if __name__ == '__main__':
    unittest.main()

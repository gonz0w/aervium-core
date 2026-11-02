# SPDX-License-Identifier: BSD-3-Clause
"""Check docs routing against real workflow source and inert Git records."""
import importlib.util
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
FULL = "steps.docs_scope.outputs.scope != 'docs'"


def workflow():
    return yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())


class WorkflowTests(unittest.TestCase):
    def test_full_checks_keep_synthetic_merge_checkout(self):
        checkout = next(step for step in workflow()['jobs']['hygiene']['steps']
                        if step.get('uses', '').startswith('actions/checkout@'))
        self.assertNotIn('ref', checkout['with'],
                         'full checks must retain GitHub synthetic merge checkout')

    def test_docs_route_excludes_composites(self):
        steps = workflow()['jobs']['hygiene']['steps']
        composites = [step for step in steps if step.get('run', '').startswith(
            ('make tools', 'make go-', 'make check lint test'))]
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
        self.assertIn('docs|full)', selected['run'])
        self.assertIn('exit 1', selected['run'])
        self.assertEqual(selected['env']['CI_EXPECTED_SHA'], '${{ github.sha }}')
        docs = [step for step in steps if step.get('if') == "steps.docs_scope.outputs.scope == 'docs'"]
        self.assertEqual(len(docs), 1)
        self.assertIn('make check lint secrets', docs[0]['run'])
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
                                        env={**os.environ, 'GITHUB_OUTPUT': str(output),
                                             'PATH': str(Path(sys.executable).parent) + os.pathsep + os.environ['PATH']},
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode == 0, expected is not None)
                self.assertEqual(output.read_text(), '' if expected is None else 'scope=' + expected + '\n')

class ScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('ci_docs_scope', ROOT / 'tools/ci-docs-scope.py')
        cls.scope = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.scope)

    def record(self, path='README.md', status='M', old='100644', new='100644'):
        return (f':{old} {new} ' + ('0' if status == 'A' else 'a') * 40 + ' ' + 'b' * 40 + f' {status}\0{path}\0').encode()

    def test_exact_docs_paths_and_regular_additions(self):
        for name in self.scope.DOC_PATHS:
            self.assertEqual(self.scope.raw_scope(self.record(name)), 'docs', name)
        self.assertEqual(self.scope.raw_scope(self.record(status='A', old='000000')), 'docs')

    def test_unsafe_unknown_mixed_and_executable_inputs_are_full(self):
        for name in ('docs/new.md', 'docs/evidence.json', 'tools/new.md', 'tools/temper/check_policy.py',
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

if __name__ == '__main__':
    unittest.main()

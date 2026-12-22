# SPDX-License-Identifier: BSD-3-Clause
"""Portable orchestration/config fixtures. Never execute a product or real cache."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPONENTS = ('core', 'console', 'conformance')


def load_cache():
    spec = importlib.util.spec_from_file_location('monorepo_cache', ROOT / 'tools/ci-cache.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_tool_entries(root):
    """Nonexecuted placeholders satisfy only the aggregate executable preflight."""
    for component in ('', 'console', 'conformance'):
        for tool in ('venv/bin/python3', 'bin/shellcheck', 'bin/actionlint', 'bin/gitleaks'):
            file = root / component / '.tools' / tool
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text('# Synthetic, nonexecuted tool-existence fixture\n')
            file.chmod(0o755)


class RepositoryHomeTests(unittest.TestCase):
    def test_product_readme_is_the_github_entry_point(self):
        # GitHub chooses a README in .github before the repository root.
        overrides = [p.name for p in (ROOT / '.github').iterdir()
                     if p.is_file() and p.name.casefold().split('.')[0] == 'readme']
        self.assertEqual(overrides, [], "Move configuration notes out of GitHub's README slot")
        self.assertTrue((ROOT / 'README.md').is_file())


class AggregateTests(unittest.TestCase):
    def test_sequential_success_and_each_component_failure(self):
        goals = {'monorepo-source': ['check', 'lint', 'secrets'],
                 'monorepo-precommit': ['check', 'secrets'],
                 'monorepo-full': ['check', 'lint', 'test', 'secrets', 'go-quality']}
        with tempfile.TemporaryDirectory(prefix='monorepo-stubs-') as temporary:
            root = Path(temporary)
            source_tool_entries(root)
            log = root / 'calls.jsonl'
            stub = root / 'component-make'
            stub.write_text('#!' + sys.executable + '\n' + '''import json, os, sys
args = sys.argv[1:]
component = args[1] if args[:1] == ['-C'] else 'core'
with open(os.environ['CALL_LOG'], 'a') as out:
    out.write(json.dumps({'component': component, 'args': args}) + '\\n')
raise SystemExit(19 if component == os.environ.get('FAIL_COMPONENT') else 0)
''')
            stub.chmod(0o755)
            for aggregate, local in goals.items():
                expected = [local, ['-C', 'console'] + [x for x in local if x != 'go-quality'],
                            ['-C', 'conformance'] + local]
                for failure in (None, *COMPONENTS):
                    with self.subTest(aggregate=aggregate, failure=failure):
                        log.write_text('')
                        env = {**os.environ, 'CALL_LOG': str(log), 'FAIL_COMPONENT': failure or ''}
                        result = subprocess.run(['make', '--no-print-directory', '-f', str(ROOT / 'Makefile'),
                                                 aggregate, 'MAKE=' + str(stub)], cwd=root, env=env,
                                                capture_output=True, timeout=10)
                        rows = [json.loads(line) for line in log.read_text().splitlines()]
                        count = 3 if failure is None else COMPONENTS.index(failure) + 1
                        self.assertEqual([x['args'] for x in rows], expected[:count])
                        self.assertEqual(result.returncode == 0, failure is None)

    def test_missing_command_fails_and_root_hook_uses_aggregate(self):
        with tempfile.TemporaryDirectory(prefix='monorepo-hook-') as temporary:
            root = Path(temporary)
            source_tool_entries(root)
            result = subprocess.run(['make', '-f', str(ROOT / 'Makefile'), 'monorepo-source',
                                     'MAKE=' + str(root / 'missing-tool')], cwd=root, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            fake_make = root / 'make'
            fake_make.write_text('#!/bin/sh\n[ "$*" = monorepo-precommit ] || exit 23\nexit "${STUB_RESULT:-0}"\n')
            fake_make.chmod(0o755)
            for status in ('0', '17'):
                result = subprocess.run(['sh', str(ROOT / '.githooks/pre-commit')], cwd=root,
                                        env={**os.environ, 'PATH': str(root) + os.pathsep + os.environ['PATH'],
                                             'STUB_RESULT': status}, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, int(status))

    def test_missing_child_cached_python_stops_every_aggregate_before_commands(self):
        with tempfile.TemporaryDirectory(prefix='monorepo-missing-tools-') as temporary:
            root = Path(temporary)
            source_tool_entries(root)
            log = root / 'unexpected-calls'
            stub = root / 'component-make'
            stub.write_text('#!/bin/sh\nprintf called >> "' + str(log) + '"\n')
            stub.chmod(0o755)
            for component in COMPONENTS[1:]:
                python = root / component / '.tools/venv/bin/python3'
                python.chmod(0o644)
                for aggregate in ('monorepo-source', 'monorepo-precommit', 'monorepo-full'):
                    result = subprocess.run(['make', '-f', str(ROOT / 'Makefile'), aggregate,
                                             'MAKE=' + str(stub)], cwd=root, capture_output=True, timeout=10)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn((component + '/.tools/venv/bin/python3').encode(), result.stderr)
                    self.assertFalse(log.exists())
                python.chmod(0o755)

    def test_child_hook_installation_refuses_without_git_mutation(self):
        for component in COMPONENTS[1:]:
            result = subprocess.run(['make', '-f', str(ROOT / component / 'Makefile'), 'hooks'],
                                    cwd=ROOT / component, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'make -C .. hooks', result.stderr)

    def test_full_workflow_and_explicit_lint_paths(self):
        jobs = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())['jobs']
        self.assertEqual({j['name'] for j in jobs.values()}, {'repo-hygiene', 'pr-title', 'dco'})
        steps = jobs['hygiene']['steps']
        full = [s for s in steps if s.get('run') == 'make monorepo-full']
        self.assertEqual(len(full), 1)
        self.assertEqual(full[0]['if'], "steps.docs_scope.outputs.scope == 'full'")
        self.assertFalse(any(s.get('id') == 'profile' for s in steps))
        docs = next(s for s in steps if s.get('if') == "steps.docs_scope.outputs.scope == 'docs'")['run']
        self.assertEqual(docs.count('--verify-source'), 2)
        self.assertLess(docs.index('--verify-source'), docs.index('make monorepo-source'))
        self.assertGreater(docs.rindex('--verify-source'), docs.index('make monorepo-source'))
        for forbidden in ('make tools', 'go-tools', 'make test', 'unittest'):
            self.assertNotIn(forbidden, docs)
        cache = next(s for s in steps if 'tools/ci-cache.py core' in s.get('run', ''))['run']
        for component in COMPONENTS:
            self.assertIn('python3 tools/ci-cache.py ' + component, cache)
            directory = ROOT if component == 'core' else ROOT / component
            makefile = (directory / 'Makefile').read_text()
            line = next(x for x in makefile.splitlines() if '.tools/bin/actionlint ' in x)
            self.assertIn('PATH="$(CURDIR)/.tools/bin:$$PATH"', line)
            self.assertIn('-config-file .github/actionlint.yaml', line)
            expected = sorted(str(p.relative_to(directory)) for p in (directory / '.github/workflows').glob('*.yml'))
            self.assertEqual(sorted(x for x in line.split() if x.startswith('.github/workflows/')), expected)


class ComponentCacheTests(unittest.TestCase):
    def setUp(self):
        self.cache = load_cache()
        capacity = patch.object(self.cache, 'storage_preflight')
        self.capacity = capacity.start()
        self.addCleanup(capacity.stop)
        self.temporary = tempfile.TemporaryDirectory(prefix='monorepo-cache-fixture-')
        self.addCleanup(self.temporary.cleanup)
        self.root = (Path(self.temporary.name) / 'checkout').resolve()
        self.base = (Path(self.temporary.name) / 'tool-cache').resolve()
        for component in COMPONENTS:
            path = self.root if component == 'core' else self.root / component
            path.mkdir(parents=True, exist_ok=True)
            (path / 'go.mod').write_text('module github.com/gonz0w/aervium-' + component + '\n')
            (path / '.python-version').write_text('3.14.7\n')
        for name, value in (('python_version', '3.14.7'), ('system', 'FixtureOS'), ('machine', 'FixtureArch')):
            guard = patch.object(self.cache.platform, name, return_value=value)
            guard.start()
            self.addCleanup(guard.stop)

    def attach(self, component='core', repository='gonz0w/aervium-core'):
        return self.cache.attach(self.root, self.base, repository, component)

    def test_namespaces_are_distinct_and_idempotent_without_sibling_fallback(self):
        profile = 'FixtureOS-FixtureArch-3.14.7'
        sibling = self.base / 'aervium/aervium-console' / profile
        sibling.mkdir(parents=True)
        (sibling / 'not-ours').write_text('synthetic marker')
        destinations = [self.attach(component) for component in COMPONENTS]
        self.assertEqual(len(set(destinations)), 3)
        self.assertEqual(self.capacity.call_count, 3)
        self.capacity.reset_mock()
        self.assertEqual(destinations[0], self.base / 'aervium/aervium-core' / profile)
        for component, destination in zip(COMPONENTS, destinations):
            self.assertTrue(destination.is_relative_to(self.base / 'aervium/aervium-core'))
            self.assertEqual(self.attach(component), destination)
            self.assertFalse((destination / 'not-ours').exists())
        self.assertEqual(self.capacity.call_count, 3)

    def test_redirected_legacy_namespace_stops_new_attachment_and_reuse(self):
        destination = self.attach()
        outside = Path(self.temporary.name) / 'outside'
        (outside / 'bsdcloud-core').mkdir(parents=True)
        (self.base / 'bsdcloud').symlink_to(outside, target_is_directory=True)
        for component in ('console', 'core'):
            with self.subTest(component=component), self.assertRaises(ValueError):
                self.attach(component)
        self.assertFalse((self.root / 'console/.tools').is_symlink())
        self.assertEqual((self.root / '.tools').resolve(), destination)

    def test_core_legacy_alias_only(self):
        legacy = self.base / 'bsdcloud/bsdcloud-core/FixtureOS-FixtureArch-3.14.7'
        legacy.mkdir(parents=True)
        self.assertEqual(self.attach(repository='gonz0w/bsdcloud-core'), legacy)
        self.capacity.assert_called_once_with([legacy.parent])
        namespace = self.base / 'aervium/aervium-core'
        for component in ('console', 'conformance'):
            self.assertNotEqual(self.attach(component), legacy)
            self.capacity.assert_called_with([namespace, legacy.parent])
        self.assertEqual(self.attach(), legacy)
        self.capacity.assert_called_with([legacy.parent, namespace])

    def test_capacity_refusal_prevents_attachment_and_reuse(self):
        destination = self.attach()
        self.capacity.side_effect = ValueError('output budget exceeded')
        for component in ('console', 'core'):
            with self.subTest(component=component), self.assertRaisesRegex(ValueError, 'budget'):
                self.attach(component)
        self.assertFalse((self.root / 'console/.tools').is_symlink())
        self.assertEqual((self.root / '.tools').resolve(), destination)

    def test_bad_repository_component_identity_and_path_refused(self):
        for repository in ('other/aervium-core', 'gonz0w/aervium-console', 'gonz0w/aervium-conformance',
                           'gonz0w/aervium-core/extra', 'gonz0w/../aervium-core'):
            with self.assertRaises(ValueError): self.attach(repository=repository)
        for component in ('', '../console', 'console/../core', '/core', 'unknown'):
            with self.assertRaises(ValueError): self.attach(component)
        (self.root / 'console/go.mod').write_text('module github.com/gonz0w/aervium-core\n')
        with self.assertRaises(ValueError): self.attach('console')
        (self.root / 'conformance/.python-version').write_text('0.0.0\n')
        with self.assertRaises(ValueError): self.attach('conformance')
        with patch.object(self.cache.platform, 'machine', return_value='../outside'):
            with self.assertRaises(ValueError): self.attach()

    def test_conflicting_tools_and_redirected_checkout_or_cache_refused(self):
        link = self.root / 'console/.tools'
        link.mkdir()
        with self.assertRaises(ValueError): self.attach('console')
        self.assertFalse(self.base.exists(), 'a conflicting checkout must not create a cache')
        link.rmdir()
        link.symlink_to(self.root / 'missing-cache')
        with self.assertRaises(ValueError): self.attach('console')
        link.unlink()
        outside = Path(self.temporary.name) / 'outside'
        outside.mkdir()
        namespace = self.base / 'aervium'
        namespace.parent.mkdir()
        namespace.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError): self.attach('console')
        namespace.unlink()
        shutil.rmtree(self.root / 'console')
        (self.root / 'console').symlink_to(outside, target_is_directory=True)
        with self.assertRaises(ValueError): self.attach('console')


class NestedCheckerTests(unittest.TestCase):
    def test_three_exact_workflow_roots_and_nested_content_failures(self):
        with tempfile.TemporaryDirectory(prefix='monorepo-checker-fixture-') as temporary:
            root = Path(temporary)
            required = ('README.md', 'CONTRIBUTING.md', 'SECURITY.md', 'GOVERNANCE.md', 'AGENTS.md',
                        'LICENSE', 'CODE_OF_CONDUCT.md', '.github/CODEOWNERS',
                        '.github/PULL_REQUEST_TEMPLATE.md', 'docs/templates/TDD_TEMPLATE.md')
            for name in required:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('Synthetic source checker fixture\n')
            (root / '.github/dependabot.yml').write_text('version: 2\nupdates: []\n')
            (root / 'tools').mkdir()
            shutil.copyfile(ROOT / 'tools/check-repo.py', root / 'tools/check-repo.py')
            good = 'permissions:\n  contents: read\njobs:\n  source:\n    steps:\n      - uses: actions/checkout@' + 'a' * 40 + '\n'
            workflow_paths = [root / prefix / '.github/workflows/repository.yml' for prefix in ('', 'console', 'conformance')]
            for file in workflow_paths:
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(good)
            def check():
                return subprocess.run([sys.executable, '-B', 'tools/check-repo.py'], cwd=root,
                                      capture_output=True, timeout=15)
            self.assertEqual(check().returncode, 0)
            for file in workflow_paths:
                for bad, message in ((good.replace('a' * 40, 'main'), b'full commit SHA'),
                                     (good.replace('contents: read', 'contents: write'), b'default permissions')):
                    file.write_text(bad)
                    result = check()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                file.write_text(good)
            for relative, content, message in [('console/nested.md', '[missing](absent.md)\n', b'missing local link'),
                                                ('conformance/nested.json', '{broken\n', b'invalid configuration')]:
                file = root / relative
                file.write_text(content)
                result = check()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                file.unlink()
            arbitrary = root / 'archive/.github/workflows/inert.yml'
            arbitrary.parent.mkdir(parents=True)
            arbitrary.write_text('historical: inert\n')
            self.assertEqual(check().returncode, 0, 'only the three exact workflow roots select workflow semantics')


if __name__ == '__main__':
    unittest.main()

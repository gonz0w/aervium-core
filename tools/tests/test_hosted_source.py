# SPDX-License-Identifier: BSD-3-Clause
"""Standing hosted routing, using the actual workflow and inert fixtures."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


class HostedSource(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load(Path('.github/workflows/repository.yml').read_text())

    def test_all_three_routes_are_explicit(self):
        for job in self.workflow['jobs'].values():
            route = job['runs-on']
            self.assertIn("vars.AERVIUM_HOSTED_SOURCE == 'v1'", route)
            self.assertIn("github.event_name == 'pull_request'", route)
        self.assertIn('foundation-v2-', self.workflow['concurrency']['group'])
        self.assertIn('github.run_id', self.workflow['concurrency']['group'])

    def test_hosted_selector_stops_before_full(self):
        steps = self.workflow['jobs']['hygiene']['steps']
        step = next(s for s in steps if s.get('id') == 'docs_scope')
        self.assertIn('HOSTED_SOURCE', step['run'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'tools').mkdir()
            script = root / 'tools/ci-docs-scope.py'
            script.write_text("print('full')")
            output = root / 'out'
            result = subprocess.run(['bash', '-c', step['run']], cwd=root,
                                    env={'HOSTED_SOURCE': 'true', 'GITHUB_OUTPUT': str(output)},
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())

    def test_three_toolsets_before_source(self):
        steps = self.workflow['jobs']['hygiene']['steps']
        prep = next(i for i, s in enumerate(steps) if s.get('id') == 'hosted_tools')
        self.assertIn('for component in . console conformance', steps[prep]['run'])
        self.assertLess(prep, next(i for i, s in enumerate(steps) if 'make monorepo-source' in s.get('run', '')))

    def test_exact_merge_scope_controls_hosted_execution(self):
        step = next(s for s in self.workflow['jobs']['hygiene']['steps'] if s.get('id') == 'docs_scope')
        classifier = Path('tools/ci-docs-scope.py').read_bytes()
        for path, accepted in [('README.md', True), ('console/README.md', False),
                               ('tools/ci-docs-scope.py', False), ('tools/subprocess.py', False)]:
            with self.subTest(path=path), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)

                def git(*args):
                    return subprocess.check_output(['git', '-c', 'user.name=Fixture',
                                                    '-c', 'user.email=fixture@example.invalid',
                                                    '-c', 'commit.gpgsign=false', *args], cwd=root).decode().strip()

                git('init', '-q', '-b', 'main')
                (root / 'tools').mkdir()
                (root / 'tools/ci-docs-scope.py').write_bytes(classifier)
                git('add', '.')
                git('commit', '-qm', 'base')
                base = git('rev-parse', 'HEAD')
                git('update-ref', 'refs/remotes/origin/main', base)
                git('checkout', '-qb', 'candidate')
                (root / path).parent.mkdir(exist_ok=True)
                (root / path).write_text("print('docs')\n")
                git('add', '.')
                git('commit', '-qm', 'change')
                head = git('rev-parse', 'HEAD')
                git('checkout', '-q', 'main')
                git('merge', '-q', '--no-ff', '-m', 'preview', head)
                output = root / '.git/output'
                import os
                result = subprocess.run(['bash', '-c', step['run']], cwd=root, capture_output=True,
                                        env=dict(PATH=os.environ['PATH'], HOSTED_SOURCE='true',
                                                 GITHUB_OUTPUT=str(output), CI_EVENT='pull_request',
                                                 CI_BASE_REF='main', BASE_SHA=base, HEAD_SHA=head,
                                                 CI_EXPECTED_SHA=git('rev-parse', 'HEAD')))
                self.assertEqual(result.returncode == 0, accepted, result.stderr)
                self.assertEqual(output.read_text() if output.exists() else '', 'scope=docs\n' if accepted else '')

                if path == 'tools/subprocess.py':
                    dco = next(s for s in self.workflow['jobs']['dco']['steps']
                               if s['name'] == 'Verify author sign-offs')
                    self.assertIn('python3 -I -B', dco['run'])
                    rejected = subprocess.run(['bash', '-c', dco['run']], cwd=root, capture_output=True,
                                              env=dict(PATH=os.environ['PATH'], HOSTED_SOURCE='true',
                                                       BASE_SHA=base, HEAD_SHA=head))
                    self.assertEqual(rejected.returncode, 1)
                    self.assertIn(b'tools/subprocess.py', rejected.stdout)

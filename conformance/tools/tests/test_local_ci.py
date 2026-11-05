# SPDX-License-Identifier: BSD-3-Clause
"""Guard conservative path selection, required statuses and paid-job boundaries."""
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import yaml

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LocalCITests(unittest.TestCase):
    def test_documentation_diff_gets_foundation_but_unknown_and_removed_code_get_full(self):
        select = load('ci-profile').profile
        for names, expected in ((b'README.md\0docs/testing/evidence.json\0', 'foundation'),
                                (b'docs/new.go\0', 'full'), (b'go.sum\0', 'full'),
                                (b'tools/pins.json\0', 'full'), (b'.github/workflows/repository.yml\0', 'full'),
                                (b'internal/old.go\0docs/old.md\0', 'full'), (b'', 'full')):
            run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=b''.join(b'M\0' + name + b'\0' for name in names.split(b'\0') if name)))
            self.assertEqual(select('pull_request', 'a' * 40, 'b' * 40, run), expected)
            self.assertIn('--no-renames', run.call_args.args[0])
        run = Mock(side_effect=subprocess.CalledProcessError(1, 'git'))
        self.assertEqual(select('pull_request', 'a' * 40, 'b' * 40, run), 'full')
        self.assertEqual(select('pull_request', 'bad', 'bad'), 'full')
        self.assertEqual(select('workflow_dispatch'), 'full')
        self.assertEqual(select('push'), 'foundation')

    def test_isolated_python_tools_do_not_skip_unknown_or_go_changes(self):
        selector = load('ci-profile')
        for name in selector.PYTHON_ONLY:
            self.assertEqual(selector.selection([name, 'README.md'])['profile'], 'foundation')
        for name in ('tools/new_cli_helper.py', 'tools/ci-profile.py',
                     'tools/tests/test_local_ci.py', 'internal/probe/fields.go',
                     'go.mod', '.github/workflows/repository.yml'):
            self.assertEqual(selector.selection(['tools/cli-vm.py', name])['profile'], 'full')
        run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=b'D\0tools/cli-vm.py\0'))
        self.assertEqual(selector.plan('pull_request', 'a' * 40, 'b' * 40, run)['profile'], 'full')

    def test_required_statuses_are_local_and_always_present_for_documentation(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())
        event = workflow.get('on', workflow.get(True))
        self.assertNotIn('paths', event['pull_request'] or {})
        jobs = workflow['jobs']
        self.assertEqual({job['name'] for job in jobs.values()}, {'repo-hygiene', 'pr-title', 'dco'})
        for job in jobs.values():
            self.assertEqual(job['runs-on'], "${{ fromJSON(vars.TEMPER_CI_BOOTSTRAP != '' && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.user.login == github.repository_owner && github.base_ref == 'main' && github.run_attempt == 1 && '[\"ubuntu-24.04\"]' || '[\"self-hosted\",\"macOS\",\"ARM64\",\"aervium-local\"]') }}")
            self.assertEqual(job['steps'][0]['name'], 'Validate finite bootstrap metadata')
            guard = job['steps'][1]
            self.assertEqual(guard['name'], 'Require trusted maintainer candidate')
            self.assertIn('head.repo.full_name == github.repository', guard['env']['TRUSTED_CANDIDATE'])
            self.assertIn('user.login == github.repository_owner', guard['env']['TRUSTED_CANDIDATE'])
            rejected = subprocess.run(['sh', '-c', guard['run']], env={'TRUSTED_CANDIDATE': 'false'},
                                      capture_output=True)
            self.assertNotEqual(rejected.returncode, 0)
            accepted = subprocess.run(['sh', '-c', guard['run']], env={'TRUSTED_CANDIDATE': 'true'},
                                      capture_output=True)
            self.assertEqual(accepted.returncode, 0)
        self.assertNotIn('if', jobs['hygiene'])
        self.assertTrue(any(step.get('run') == 'make check lint test secrets' for step in jobs['hygiene']['steps']))
        for step in jobs['hygiene']['steps']:
            if step.get('run') in ('make go-tools', 'make go-quality'):
                self.assertEqual(step['if'], "steps.docs_scope.outputs.scope == 'full' && steps.profile.outputs.profile != 'foundation'" if step['run'] == 'make go-tools' else "steps.docs_scope.outputs.scope == 'full' && steps.profile.outputs.profile == 'full'")

    def test_deleted_renamed_and_malformed_diffs_fail_closed(self):
        selector = load('ci-profile')
        for output in (b'D\0README.md\0', b'R100\0old.go\0new.go\0',
                       b'M\0README.md', b'M\0\0', b'Z\0README.md\0', b'\xff'):
            run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=output))
            self.assertEqual(selector.plan('pull_request', 'a' * 40, 'b' * 40, run)['profile'], 'full')

    def test_selector_errors_or_invalid_output_cannot_skip_go_checks(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())
        step = next(step for step in workflow['jobs']['hygiene']['steps'] if step.get('id') == 'profile')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tools').mkdir()
            output = root / 'output'
            script = root / 'tools/ci-profile.py'
            for source, succeeds in (("raise SystemExit(1)", False),
                                     ("print('unexpected')", False),
                                     ("print('full')", True), ("print('focused')", True),
                                     ("print('foundation')", True)):
                script.write_text(source)
                output.write_text('')
                result = subprocess.run(['sh', '-c', step['run']], cwd=root, capture_output=True,
                                        env={**os.environ, 'GITHUB_OUTPUT': str(output)})
                self.assertEqual(result.returncode == 0, succeeds)
                if not succeeds:
                    self.assertEqual(output.read_text(), '')

    def test_focused_workflow_remains_inside_required_hygiene(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())
        steps = workflow['jobs']['hygiene']['steps']
        focused = [step for step in steps if step.get('run') == 'make go-focused']
        self.assertEqual(len(focused), 1)
        self.assertEqual(focused[0]['if'], "steps.docs_scope.outputs.scope == 'full' && steps.profile.outputs.profile == 'focused'")
        self.assertEqual(set(focused[0]['env']), {'CI_EVENT', 'BASE_SHA', 'HEAD_SHA'})
        self.assertEqual(load('ci-profile').plan('workflow_dispatch')['profile'], 'full')
        quality = (ROOT / 'tools/go-quality.sh').read_text()
        self.assertIn('sh tools/go-checks.sh', quality)
        self.assertIn('python3 tools/go-race-full.py', quality)
        self.assertIn('-fuzztime=', quality)
        self.assertIn("'freebsd amd64'", quality)
        self.assertIn("'openbsd amd64'", quality)
        commands = load('go-focused').commands
        for plan in ({'profile': 'full'}, {'profile': 'foundation'},
                     {'profile': 'focused', 'packages': [], 'tests': []}):
            with self.assertRaises(ValueError):
                commands(plan)

    def test_compiled_inventory_cannot_silently_skip_selected_tests(self):
        runner = load('go-focused')
        plan = {'profile': 'focused', 'packages': ['./internal/probe'], 'tests': ['TestExpected']}
        run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout='TestOther\nok package\n'))
        with self.assertRaises(ValueError):
            runner.verify_inventory(plan, run)
        run.return_value.stdout = 'TestExpected\nok package\n'
        runner.verify_inventory(plan, run)
        self.assertIn('-list', run.call_args.args[0])

    def test_real_git_diff_selects_changes_and_rejects_removal(self):
        selector = load('ci-profile')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            def git(*args):
                return subprocess.run(['git', '-c', 'commit.gpgsign=false',
                                       '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                                       *args], cwd=root, check=True, capture_output=True).stdout.decode().strip()
            git('config', 'maintenance.auto', 'false')
            git('config', 'gc.auto', '0')
            git('config', 'core.hooksPath', '/dev/null')
            (root / 'README.md').write_text('initial')
            git('add', '.')
            git('commit', '-qm', 'initial')
            base = git('rev-parse', 'HEAD')
            (root / 'README.md').write_text('updated')
            git('commit', '-qam', 'docs')
            head = git('rev-parse', 'HEAD')
            def run(command, **kwargs):
                return subprocess.run(command, cwd=root, **kwargs)
            self.assertEqual(selector.plan('pull_request', base, head, run, root)['profile'], 'foundation')
            (root / 'README.md').unlink()
            git('commit', '-qam', 'remove')
            self.assertEqual(selector.plan('pull_request', head, git('rev-parse', 'HEAD'), run, root)['profile'], 'full')

    def test_conformance_focus_unions_dependencies_and_shared_regressions(self):
        selector = load('ci-profile')
        plan = selector.selection(['internal/probe/user_policy_document_inputs.go',
                                   'internal/probe/user_policy_document_inputs_test.go',
                                   'internal/probe/role_update_trust_documents.go',
                                   'internal/probe/user_policy_quota.go',
                                   'internal/probe/iam.go', 'internal/probe/roles.go', 'README.md'])
        self.assertEqual(plan['profile'], 'focused')
        for name in ('TestUserPolicyDocumentLifecycleSDKSequenceAndCleanup',
                     'TestUserPolicyDocumentRejectionsWireAndPreservation',
                     'TestUserPolicyQuotaSDKSequenceAndCleanup',
                     'TestUpdateTrustLifecycleSDKSequenceAndCleanup',
                     'TestUpdateTrustRejectionsWireAndPreservation',
                     'TestQueryErrorEnvelope', 'TestQuerySuccessOperationShapes',
                     'TestUserFieldRegressions', 'TestLoadRejectsUnsafeEndpoints'):
            self.assertIn(name, plan['tests'])
        self.assertNotIn('TestUserPaginationSDKSequenceAndCleanup', plan['tests'])
        commands = load('go-focused').commands(plan)
        self.assertEqual(commands[0], ['sh', 'tools/go-checks.sh'])
        self.assertEqual(commands[1], ['sh', 'tools/go.sh', 'test', './...', '-count=1'])
        self.assertIn('-race', commands[2])
        self.assertEqual(commands[2][-2], '-run')
        self.assertTrue(commands[2][-1].startswith('^(') and commands[2][-1].endswith(')$'))

    def test_conformance_shared_unknown_and_mismatched_glue_get_full(self):
        selector = load('ci-profile')
        leaf = 'internal/probe/user_pagination.go'
        for name in ('internal/probe/fields.go', 'internal/probe/probe.go',
                     'internal/probe/success.go', 'internal/probe/wire.go',
                     'internal/probe/policy_documents.go', 'internal/probe/user_key_required.go',
                     'internal/probe/role_policy_required.go', 'internal/probe/new_helper.go',
                     'go.sum', '.github/workflows/repository.yml', 'tools/go-focused.py',
                     'internal/probe/roles.go'):
            self.assertEqual(selector.selection([leaf, name])['profile'], 'full')
        for name in selector.GLUE:
            self.assertEqual(selector.selection([name])['profile'], 'full')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.assertEqual(selector.selection([leaf], root)['profile'], 'full')
            path = root / 'internal/probe'
            path.mkdir(parents=True)
            for stem in (*selector.COMMON, 'user_pagination'):
                (path / (stem + '_test.go')).write_text('// tests removed')
            self.assertEqual(selector.selection([leaf], root)['profile'], 'full')

    def test_new_direct_fixture_is_added_to_dependent_race_tests(self):
        selector = load('ci-profile')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'internal/probe'
            path.mkdir(parents=True)
            for stem in (*selector.COMMON, 'user_key_required'):
                name = stem + '_test.go'
                (path / name).write_text((ROOT / 'internal/probe' / name).read_text())
            fixture = path / 'access_key_bounds_test.go'
            fixture.write_text('package probe\nfunc TestAdditionalKeyBoundary(t *testing.T) {}\n')
            plan = selector.selection(['internal/probe/access_key_bounds_test.go'], root)
            self.assertEqual(plan['profile'], 'focused')
            self.assertIn('TestAdditionalKeyBoundary', plan['tests'])
            self.assertIn('TestAccessKeyInputBoundsWireAndPreservation', plan['tests'])
            fixture.write_text('//go:build ignored\npackage probe\nfunc TestConditional(t *testing.T) {}\n')
            self.assertEqual(selector.selection(['internal/probe/access_key_bounds_test.go'], root)['profile'], 'full')

    def test_every_registered_leaf_has_nonempty_dependency_tests(self):
        selector = load('ci-profile')
        for stem in selector.GROUPS:
            for suffix in ('.go', '_test.go'):
                name = 'internal/probe/' + stem + suffix
                if (ROOT / name).exists():
                    with self.subTest(path=name):
                        plan = selector.selection([name])
                        self.assertEqual(plan['profile'], 'focused')
                        self.assertTrue(plan['tests'])

    def test_hosted_bsd_requires_explicit_paid_opt_in(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/bsd-smoke.yml').read_text())
        event = workflow.get('on', workflow.get(True))
        self.assertIs(event['workflow_dispatch']['inputs']['allow_hosted']['default'], False)
        for job in workflow['jobs'].values():
            self.assertEqual(job['if'], 'inputs.allow_hosted == true')

    def test_repository_rename_reuses_only_its_own_existing_cache(self):
        cache = load('ci-cache')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'checkout'
            root.mkdir()
            version = cache.platform.python_version()
            (root / '.python-version').write_text(version + '\n')
            tool_cache = Path(temporary) / 'cache'
            legacy = tool_cache / 'bsdcloud' / 'bsdcloud-core' / (cache.platform.system() + '-' + cache.platform.machine() + '-' + version)
            legacy.mkdir(parents=True)
            (legacy / 'keep').write_text('verified-cache')
            for repository in ('gonz0w/bsdcloud-core', 'gonz0w/aervium-core'):
                cache.attach(root, tool_cache, repository)
                self.assertEqual((root / '.tools').resolve(), legacy.resolve())
                self.assertEqual((root / '.tools/keep').read_text(), 'verified-cache')
                (root / '.tools').unlink()
            cache.attach(root, tool_cache, 'gonz0w/aervium-console')
            self.assertNotEqual((root / '.tools').resolve(), legacy.resolve())
            self.assertFalse((root / '.tools/keep').exists())
            for repository in ('other/aervium-core', 'gonz0w/aervium-core/extra', 'gonz0w/unknown'):
                with self.assertRaises(ValueError):
                    cache.attach(root, tool_cache, repository)

    def test_cache_cannot_replace_a_developer_directory_or_cross_repositories(self):
        cache = load('ci-cache')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'checkout'
            root.mkdir()
            (root / '.python-version').write_text(cache.platform.python_version() + '\n')
            (root / '.tools').mkdir()
            with self.assertRaises(ValueError):
                cache.attach(root, Path(temporary) / 'cache', 'gonz0w/aervium-core')
            (root / '.tools').rmdir()
            cache.attach(root, Path(temporary) / 'cache', 'gonz0w/aervium-core')
            self.assertTrue((root / '.tools').is_symlink())
            with self.assertRaises(ValueError):
                cache.attach(root, Path(temporary) / 'cache', 'another/repo')

    def test_checkout_cleanup_preserves_external_cache_and_can_reattach(self):
        cache = load('ci-cache')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'checkout'
            root.mkdir()
            (root / '.python-version').write_text(cache.platform.python_version() + '\n')
            cache.attach(root, Path(temporary) / 'cache', 'gonz0w/aervium-core')
            sentinel = (root / '.tools').resolve() / 'keep'
            sentinel.write_text('cached')
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            subprocess.run(['git', 'clean', '-ffdx'], cwd=root, capture_output=True, check=True)
            self.assertFalse((root / '.tools').is_symlink())
            self.assertEqual(sentinel.read_text(), 'cached')
            (root / '.python-version').write_text(cache.platform.python_version() + '\n')
            cache.attach(root, Path(temporary) / 'cache', 'gonz0w/aervium-core')
            self.assertEqual((root / '.tools/keep').read_text(), 'cached')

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

    def test_required_statuses_are_local_and_always_present_for_documentation(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())
        event = workflow.get('on', workflow.get(True))
        self.assertNotIn('paths', event['pull_request'] or {})
        jobs = workflow['jobs']
        self.assertEqual({job['name'] for job in jobs.values()}, {'repo-hygiene', 'pr-title', 'dco'})
        pair_gate = (
            "vars.TEMPER_CI_BOOTSTRAP == '' && "
            "github.repository == 'gonz0w/aervium-core' && "
            "github.event_name == 'pull_request' && "
            'github.event.pull_request.head.repo.full_name == github.repository && '
            'github.event.pull_request.user.login == github.repository_owner && '
            "github.base_ref == 'main' && github.run_attempt == 1 && "
            "vars.AERVIUM_DOCS_TARGET == format('pr-{0}-{1}-{2}', github.event.pull_request.number, "
            "github.event.pull_request.base.sha, github.event.pull_request.head.sha)"
        )
        pair_route = pair_gate + """ && '["self-hosted","macOS","ARM64","aervium-docs-pair"]' || """
        selector = next(step for step in jobs['hygiene']['steps'] if step.get('id') == 'docs_scope')
        self.assertEqual(' '.join(selector['env']['CI_DOCS_PAIR'].split()), '${{ ' + pair_gate + ' }}')
        timeout = ' '.join(jobs['hygiene']['timeout-minutes'].split())
        self.assertEqual(timeout, "${{ vars.AERVIUM_HOSTED_SOURCE == 'v1' && github.event_name == 'pull_request' && vars.TEMPER_CI_BOOTSTRAP == '' && vars.AERVIUM_DOCS_TARGET == '' && vars.AERVIUM_PR393_HEAD == '' && 20 || (vars.TEMPER_CI_BOOTSTRAP != '' || ( " + pair_gate + " )) && 10 || 55 }}")
        isolated_route = (
            "vars.AERVIUM_PR393_HEAD != '' && "
            "vars.TEMPER_CI_BOOTSTRAP == '' && "
            "github.repository == 'gonz0w/aervium-core' && "
            "github.event_name == 'pull_request' && "
            'github.event.pull_request.number == 393 && '
            'github.event.pull_request.head.repo.full_name == github.repository && '
            'github.event.pull_request.user.login == github.repository_owner && '
            "github.base_ref == 'main' && "
            "github.event.pull_request.base.sha == 'b59533bb567a659200a558c5367e814ed82023f3' && "
            'github.event.pull_request.head.sha == vars.AERVIUM_PR393_HEAD && '
            'github.run_attempt == 1 && '
            '\'["aervium-pr393-required"]\' || '
        )
        legacy_route = (
            "vars.TEMPER_CI_BOOTSTRAP != '' && "
            "github.event_name == 'pull_request' && "
            'github.event.pull_request.head.repo.full_name == github.repository && '
            'github.event.pull_request.user.login == github.repository_owner && '
            "github.base_ref == 'main' && "
            'github.run_attempt == 1 && '
            '\'["ubuntu-24.04"]\' || '
            '\'["self-hosted","macOS","ARM64","aervium-local"]\''
        )
        for job in jobs.values():
            route = ' '.join(job['runs-on'].split())
            self.assertEqual(
                route, '${{ fromJSON( vars.AERVIUM_HOSTED_SOURCE == \'v1\' && github.event_name == \'pull_request\' && vars.TEMPER_CI_BOOTSTRAP == \'\' && vars.AERVIUM_DOCS_TARGET == \'\' && vars.AERVIUM_PR393_HEAD == \'\' && \'["ubuntu-24.04"]\' || ' + pair_route + isolated_route
                + '(' + legacy_route + ') ) }}',
            )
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
        self.assertTrue(any(step.get('run') == 'make monorepo-full' for step in jobs['hygiene']['steps']))
        self.assertFalse(any(step.get('id') == 'profile' for step in jobs['hygiene']['steps']))
        for step in jobs['hygiene']['steps']:
            if step.get('run') == 'make monorepo-full':
                self.assertEqual(step['if'], "steps.docs_scope.outputs.scope == 'full'")

    def test_deleted_renamed_and_malformed_diffs_fail_closed(self):
        selector = load('ci-profile')
        for output in (b'D\0README.md\0', b'R100\0old.go\0new.go\0',
                       b'M\0README.md', b'M\0\0', b'Z\0README.md\0', b'\xff'):
            run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=output))
            self.assertEqual(selector.plan('pull_request', 'a' * 40, 'b' * 40, run)['profile'], 'full')

    def test_selector_errors_or_invalid_output_cannot_skip_go_checks(self):
        # Required routing now validates docs/full/bootstrap; Core's local focus
        # selector is not an input to the combined full route.
        workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())
        step = next(step for step in workflow['jobs']['hygiene']['steps'] if step.get('id') == 'docs_scope')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tools').mkdir()
            output = root / 'output'
            script = root / 'tools/ci-docs-scope.py'
            for source, succeeds in (("raise SystemExit(1)", False), ("print('unexpected')", False),
                                     ("print('focused')", False), ("print('foundation')", False),
                                     ("print('full')", True), ("print('docs')", True)):
                script.write_text(source)
                output.write_text('')
                result = subprocess.run(['sh', '-c', step['run']], cwd=root, capture_output=True,
                                        env={**os.environ, 'GITHUB_OUTPUT': str(output)}, timeout=10)
                self.assertEqual(result.returncode == 0, succeeds)
                if not succeeds:
                    self.assertEqual(output.read_text(), '')

    def test_full_workflow_keeps_focused_helpers_local(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/repository.yml').read_text())
        steps = workflow['jobs']['hygiene']['steps']
        focused = [step for step in steps if step.get('run') == 'make go-focused']
        self.assertEqual(focused, [])
        self.assertTrue(any(step.get('run') == 'make monorepo-full' for step in steps))
        self.assertEqual(load('ci-profile').plan('workflow_dispatch')['profile'], 'full')
        quality = (ROOT / 'tools/go-quality.sh').read_text()
        self.assertIn('sh tools/go-checks.sh', quality)
        self.assertIn('test -race ./...', quality)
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

    def test_core_test_only_focus_and_security_fallback(self):
        selector = load('ci-profile')
        plan = selector.selection(['internal/identity/user_name_bounds_test.go',
                                   'internal/devserver/health_test.go', 'README.md'])
        self.assertEqual(plan, {'profile': 'focused', 'packages': ['./internal/devserver', './internal/identity'], 'tests': []})
        for name in ('internal/identity/store.go', 'internal/policy/policy.go',
                     'internal/queryapi/iam.go', 'cmd/aervium-dev/main.go',
                     'internal/policy/arn_fuzz_test.go', 'internal/identity/unknown_test.go',
                     'go.mod', 'tools/go.sh'):
            self.assertEqual(selector.selection(['internal/identity/store_test.go', name])['profile'], 'full')
        commands = load('go-focused').commands(plan)
        self.assertEqual(commands[0], ['sh', 'tools/go-checks.sh'])
        self.assertEqual(commands[1], ['sh', 'tools/go.sh', 'test', './internal/devserver', './internal/identity', '-count=1'])
        self.assertEqual(commands[2], ['sh', 'tools/go.sh', 'test', '-race', './internal/devserver', './internal/identity', '-count=1'])

    def test_hosted_bsd_requires_explicit_paid_opt_in(self):
        workflow = yaml.safe_load((ROOT / '.github/workflows/bsd-smoke.yml').read_text())
        event = workflow.get('on', workflow.get(True))
        self.assertIs(event['workflow_dispatch']['inputs']['allow_hosted']['default'], False)
        for job in workflow['jobs'].values():
            self.assertEqual(job['if'], 'inputs.allow_hosted == true')

    def test_runner_manager_reuses_existing_registration_and_rejects_ambiguity(self):
        runner = load('local-runner')
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            with patch.object(runner, 'STATE', state):
                self.assertEqual(runner.runner_directory('aervium-core'), state / 'aervium-core')
                legacy = state / 'bsdcloud-core'
                legacy.mkdir()
                self.assertEqual(runner.runner_directory('aervium-core'), legacy)
                (state / 'aervium-core').mkdir()
                with self.assertRaises(ValueError):
                    runner.runner_directory('aervium-core')
                with self.assertRaises(ValueError):
                    runner.runner_directory('another-repo')

    def test_repository_rename_reuses_only_its_own_existing_cache(self):
        cache = load('ci-cache')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'checkout'
            root.mkdir()
            version = cache.platform.python_version()
            (root / 'go.mod').write_text('module github.com/gonz0w/aervium-core\n')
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
            with self.assertRaises(ValueError):
                cache.attach(root, tool_cache, 'gonz0w/aervium-console')
            for repository in ('other/aervium-core', 'gonz0w/aervium-core/extra', 'gonz0w/unknown'):
                with self.assertRaises(ValueError):
                    cache.attach(root, tool_cache, repository)

    def test_cache_cannot_replace_a_developer_directory_or_cross_repositories(self):
        cache = load('ci-cache')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / 'checkout'
            root.mkdir()
            (root / 'go.mod').write_text('module github.com/gonz0w/aervium-core\n')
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
            (root / 'go.mod').write_text('module github.com/gonz0w/aervium-core\n')
            (root / '.python-version').write_text(cache.platform.python_version() + '\n')
            cache.attach(root, Path(temporary) / 'cache', 'gonz0w/aervium-core')
            sentinel = (root / '.tools').resolve() / 'keep'
            sentinel.write_text('cached')
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            subprocess.run(['git', 'clean', '-ffdx'], cwd=root, capture_output=True, check=True)
            self.assertFalse((root / '.tools').is_symlink())
            self.assertEqual(sentinel.read_text(), 'cached')
            (root / 'go.mod').write_text('module github.com/gonz0w/aervium-core\n')
            (root / '.python-version').write_text(cache.platform.python_version() + '\n')
            cache.attach(root, Path(temporary) / 'cache', 'gonz0w/aervium-core')
            self.assertEqual((root / '.tools/keep').read_text(), 'cached')

# SPDX-License-Identifier: BSD-3-Clause
"""Guard conservative path selection, required statuses and paid-job boundaries."""
import importlib.util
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
            run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout=names))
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
                self.assertEqual(step['if'], "steps.docs_scope.outputs.scope == 'full' && steps.profile.outputs.profile == 'full'")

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

# SPDX-License-Identifier: BSD-3-Clause
import importlib.util
import json
from pathlib import Path
import subprocess
import threading
import unittest


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('full_race', ROOT / 'tools/go-race-full.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def listing(names):
    events = []
    for package, tests in names.items():
        events.append({'Action': 'start', 'Package': package})
        events.extend({'Action': 'output', 'Package': package, 'Output': name + '\n'} for name in tests)
        events.append({'Action': 'pass', 'Package': package})
    return '\n'.join(json.dumps(event) for event in events)


class FullRaceTests(unittest.TestCase):
    def test_large_package_uses_smaller_batches_without_losing_cases_or_seeds(self):
        names = ['TestCase' + str(index) for index in range(9)] + ['FuzzSeed', 'ExampleOne']
        compiled = runner.inventory(listing({'p': names, 'q': []}))
        plan = runner.batches(compiled)
        runner.verify(plan, compiled)
        package_batches = [tests for package, tests in plan if package == 'p']
        self.assertEqual(len(package_batches), 4)
        self.assertTrue(all(1 <= len(tests) <= 3 for tests in package_batches))
        self.assertCountEqual([name for tests in package_batches for name in tests], names)
        self.assertEqual([tests for package, tests in plan if package == 'q'], [[]])

    def test_compiled_inventory_includes_tests_seeds_examples_and_empty_packages(self):
        compiled = runner.inventory(listing({'p': ['TestOne', 'FuzzSeed', 'ExampleOne', 'BenchmarkOnly'], 'q': []}))
        self.assertEqual(compiled, {'p': ['ExampleOne', 'FuzzSeed', 'TestOne'], 'q': []})
        plan = runner.batches(compiled)
        runner.verify(plan, compiled)
        self.assertIn(('q', []), plan)
        for package, names in plan:
            cmd = runner.command(package, names)
            self.assertIn('-race', cmd)
            self.assertIn('-count=1', cmd)
            self.assertIn('-timeout=30m', cmd)
            self.assertTrue(cmd[-1].startswith('^') and cmd[-1].endswith('$'))

    def test_empty_malformed_duplicate_or_unfinished_inventory_fails_closed(self):
        valid = listing({'p': ['TestOne']})
        for bad in ('', '{}', '[]', 'bad json', listing({'p': ['TestOne', 'TestOne']}),
                    listing({'p': ['TestInvalid/Child']}),
                    valid.rsplit('\n', 1)[0], valid.replace('"pass"', '"fail"')):
            with self.subTest(bad=bad), self.assertRaises((ValueError, KeyError)):
                runner.inventory(bad)

    def test_omitted_duplicated_and_foreign_cases_or_packages_cannot_pass(self):
        compiled = {'p': ['TestOne', 'FuzzSeed'], 'q': []}
        valid = runner.batches(compiled)
        for bad in (valid[:-1], valid + [('p', ['TestOne'])], [('p', ['TestOne']), ('q', [])],
                    valid + [('other', [])], valid + [('q', [])],
                    [('p', ['TestOne', 'TestOther']), ('q', [])]):
            with self.assertRaises(ValueError):
                runner.verify(bad, compiled)

    def test_failures_do_not_skip_other_batches_and_concurrency_is_bounded(self):
        active, maximum, calls = 0, 0, []
        lock, entered, release = threading.Lock(), threading.Event(), threading.Event()
        def run(command, **kwargs):
            nonlocal active, maximum
            with lock:
                active += 1
                maximum = max(maximum, active)
                calls.append(command)
                if active == 2:
                    entered.set()
            if not release.wait(2):
                raise RuntimeError('concurrency fixture deadline')
            with lock:
                active -= 1
            return subprocess.CompletedProcess(command, int('TestFailure' in command[-1]))
        result = []
        thread = threading.Thread(target=lambda: result.append(runner.execute(
            [('p', ['TestFailure']), ('p', ['TestTwo']), ('q', ['FuzzSeed'])], run)))
        thread.start()
        try:
            self.assertTrue(entered.wait(2))
        finally:
            release.set()
            thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result, [1])
        self.assertEqual(len(calls), 3)
        self.assertEqual(maximum, 2)

    def test_successful_full_inventory_and_seed_only_batch_pass(self):
        calls = []
        def run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0)
        self.assertEqual(runner.execute(runner.batches({'p': ['FuzzSeed'], 'q': []}), run), 0)
        self.assertEqual(len(calls), 2)

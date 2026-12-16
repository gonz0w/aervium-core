# SPDX-License-Identifier: BSD-3-Clause
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('performance', Path(__file__).parents[1] / 'run-performance.py')
performance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(performance)


def report_fixture():
    return {
        'schema_version': 1, 'requirement': 'M1-PERF-001', 'mode': 'smoke',
        'sdk': performance.sdk.pinned_label(performance.sdk.MODULES),
        'environment': {'os': 'darwin', 'architecture': 'arm64', 'go': 'go1.27.1', 'gomaxprocs': 2,
                        'cpus': 18, 'memory_bytes': 128 << 30, 'kernel_release': '',
                        'userland_release': '', 'controlled_load_declared': False},
        'server_sha256': 'a' * 64, 'identities': 100, 'clients': 32, 'warmup_requests': 1024,
        'requests': 10000, 'errors': 0, 'p50_ns': 1000000, 'p95_ns': 1000000, 'p99_ns': 1000000,
        'measured_wall_ns': 1000000000, 'rss_peak_kib': 4096, 'rusage_peak_kib': 4096,
        'rss_interval_ms': 50, 'audit_requests': 11123,
        'samples': [{'action': 'GetUser' if i % 2 else 'GetCallerIdentity', 'latency_ns': 1000000, 'passed': True} for i in range(10000)],
        'rss_samples': [{'elapsed_us': 10, 'rss_kib': 4000}],
        'cases': [{'id': 'M1-PERF-001', 'name': name, 'passed': True} for name in sorted(performance.CASES)],
        'budgets_met': True, 'release_accepted': False, 'passed': True,
    }


class PerformanceEvidenceTests(unittest.TestCase):
    def test_stale_sdk_is_rejected_before_saving_a_report(self):
        report = report_fixture()
        performance.safe_report(report, True)
        report['sdk'] = 'root v1.47.1 / IAM v1.64.1 / STS v1.51.1'
        with self.assertRaises(ValueError):
            performance.safe_report(report, True)

    def test_probe_lost_reservation_does_not_signal_or_wait_again(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(performance.subprocess, 'Popen') as start, \
                patch.object(performance.GROUP_OWNER, 'leader_exited', side_effect=ChildProcessError()), \
                patch.object(performance.GROUP_OWNER, 'retire_group') as retire:
            with self.assertRaises(performance.GROUP_OWNER.CleanupDebt):
                performance.invoke_probe(['never-executed'], Path(directory), {})
            retire.assert_not_called()
            start.return_value.wait.assert_not_called()

    def test_cleanup_debt_is_recorded_and_private_work_is_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / 'evidence'
            args = ['run-performance.py', '--smoke', '--core-root', str(root), '--output', str(output)]
            try:
                raise ValueError('private primary diagnostic')
            except ValueError:
                debt = performance.GROUP_OWNER.CleanupDebt(['sole wait: TimeoutError'])
            with patch('sys.argv', args), patch('sys.stderr', new_callable=io.StringIO), \
                    patch.object(performance, 'snapshot', side_effect=debt):
                self.assertEqual(performance.main(), 1)
            failure = json.loads((output / 'failure.json').read_text())
            self.assertFalse(failure['passed'])
            self.assertTrue(failure['cleanup_debt'])
            self.assertEqual(failure['primary_failure_kind'], 'ValueError')
            self.assertTrue((output / 'private-work').is_dir())
            self.assertNotIn('private primary diagnostic', (output / 'failure.json').read_text())

    def test_smoke_cannot_accept_release(self):
        report = report_fixture()
        self.assertIs(performance.validate_report(report, True), report)
        report['release_accepted'] = True
        with self.assertRaises(ValueError):
            performance.validate_report(report, True)

    def test_incomplete_duplicated_failed_or_tampered_evidence_rejects(self):
        base = report_fixture()
        mutations = (
            lambda r: r['cases'].pop(),
            lambda r: r['cases'].__setitem__(0, r['cases'][1]),
            lambda r: r['cases'][0].update(passed=False),
            lambda r: r.update(audit_requests=11122),
            lambda r: r.update(p95_ns=100),
            lambda r: r.update(rss_peak_kib=4000),
            lambda r: r['samples'][0].update(passed=False),
            lambda r: r['samples'][0].update(latency_ns=0),
            lambda r: r['samples'][0].update(action='GetUser'),
            lambda r: r['samples'].pop(),
            lambda r: r.update(response='private-content'),
            lambda r: r['environment'].update(cpus='private-content'),
            lambda r: r['environment'].update(kernel_release='private-content'),
            lambda r: r['rss_samples'][0].update(request_id='private-content'),
        )
        for change in mutations:
            report = copy.deepcopy(base)
            change(report)
            with self.assertRaises((ValueError, TypeError)):
                performance.validate_report(report, True)

    def test_release_requires_qualified_native_environment(self):
        report = report_fixture()
        report.update(mode='release', release_accepted=True)
        with self.assertRaises(ValueError):
            performance.validate_report(report, False)
        report['environment'].update(os='freebsd', architecture='amd64', cpus=2, memory_bytes=2 << 30,
                                     kernel_release='15.1-RELEASE-p4', userland_release='15.1-RELEASE-p4', controlled_load_declared=True)
        self.assertIs(performance.validate_report(report, False), report)
        report['environment']['memory_bytes'] = 4 << 30
        with self.assertRaises(ValueError):
            performance.validate_report(report, False)

    def test_budget_miss_is_retained_as_failed_measurement(self):
        report = report_fixture()
        report.update(mode='release', passed=False, budgets_met=False, release_accepted=False,
                      p50_ns=50000000, p95_ns=50000000, p99_ns=50000000)
        for sample in report['samples']:
            sample['latency_ns'] = 50000000
        report['environment'].update(os='freebsd', architecture='amd64', cpus=2, memory_bytes=2 << 30,
                                     kernel_release='15.1-RELEASE-p4', userland_release='15.1-RELEASE-p4', controlled_load_declared=True)
        self.assertIs(performance.validate_report(report, False), report)
        self.assertFalse(report['passed'])

    def test_safe_failed_aggregate_can_be_preserved_without_acceptance(self):
        report = report_fixture()
        report['cases'][0]['passed'] = False
        report['passed'] = False
        self.assertIs(performance.safe_report(report, True), report)
        with self.assertRaises(ValueError):
            performance.validate_report(report, True)

    def test_environment_declaration_is_strict_and_does_not_accept_co_tenancy(self):
        value = {'schema_version': 1, 'environment_id': 'm1-freebsd-01', 'operator': 'gonz0w',
                 'vm_vcpus': 2, 'vm_memory_mib': 2048, 'dedicated_vm': True, 'competing_load_controlled': True}
        self.assertIs(performance.environment_record(value), value)
        for field, bad in [('dedicated_vm', False), ('competing_load_controlled', False),
                           ('vm_memory_mib', 4096), ('operator', 'private address'), ('schema_version', True)]:
            changed = dict(value)
            changed[field] = bad
            with self.assertRaises(ValueError):
                performance.environment_record(changed)
        with self.assertRaises(ValueError):
            performance.environment_record(dict(value, secret='private-value'))

    def test_existing_output_is_never_modified_or_cleaned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / 'private-work'
            work.mkdir()
            sentinel = work / 'keep'
            sentinel.write_text('existing')
            args = ['run-performance.py', '--smoke', '--core-root', directory, '--output', directory]
            with patch('sys.argv', args), patch('sys.stderr', new_callable=io.StringIO) as stderr:
                self.assertEqual(performance.main(), 1)
                self.assertNotIn(directory, stderr.getvalue())
            self.assertEqual(sentinel.read_text(), 'existing')
            self.assertFalse((root / 'failure.json').exists())

    def test_duplicate_environment_or_report_json_rejects(self):
        with self.assertRaises(ValueError):
            performance.load_json('{"dedicated_vm":false,"dedicated_vm":true}')

    def test_assume_unchanged_cannot_bind_modified_source_to_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = {'PATH': performance.TOOL_PATH, 'LC_ALL': 'C'}
            def git(*args):
                return subprocess.run(['git', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null',
                                       '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', *args],
                                      cwd=root, env=env, capture_output=True, check=True)
            git('init', '-q')
            source = root / 'fixture.go'
            source.write_text('committed source')
            git('add', 'fixture.go')
            git('commit', '-qm', 'temporary fixture')
            self.assertEqual(len(performance.snapshot(root, env)['files']), 1)
            git('update-index', '--assume-unchanged', 'fixture.go')
            source.write_text('modified source')
            self.assertFalse(git('status', '--porcelain').stdout)
            with self.assertRaises(ValueError):
                performance.snapshot(root, env)


if __name__ == '__main__':
    unittest.main()

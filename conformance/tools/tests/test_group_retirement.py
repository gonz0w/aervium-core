# SPDX-License-Identifier: BSD-3-Clause
"""No-process injection of signal/reap ordering and observation failures."""
import importlib.util
import io
import json
from pathlib import Path
import signal
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('retirement_guest', Path(__file__).parents[1] / 'cli-guest.py')
OWNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWNER)


class RetirementTests(unittest.TestCase):
    def test_lost_reservation_in_cli_closes_pipes_without_signal_or_second_wait(self):
        process = Mock(pid=731)
        with patch.object(OWNER.subprocess, 'Popen', return_value=process), \
                patch.object(OWNER.selectors, 'DefaultSelector') as selector, \
                patch.object(OWNER, 'leader_exited', side_effect=ChildProcessError()), \
                patch.object(OWNER, 'retire_group') as retire:
            selector.return_value.__enter__.return_value.get_map.return_value = {}
            with self.assertRaises(OWNER.CleanupDebt):
                OWNER.bounded(['never-executed'], {}, '.')
            retire.assert_not_called()
        process.wait.assert_not_called()
        process.stdout.close.assert_called_once()
        process.stderr.close.assert_called_once()

    def test_cli_cleanup_debt_preserves_safe_primary_and_cleanup_classes(self):
        try:
            raise TimeoutError('private command contents')
        except TimeoutError:
            debt = OWNER.CleanupDebt(['group observation: PermissionError'])
        with patch('sys.argv', ['cli-guest.py', '--workflow']), \
                patch('sys.stdin', SimpleNamespace(buffer=io.BytesIO(b'{}'))), \
                patch('sys.stdout', new_callable=io.StringIO) as output, \
                patch.object(OWNER, 'workflow', side_effect=debt):
            self.assertEqual(OWNER.main(), 1)
        record = json.loads(output.getvalue())
        self.assertTrue(record['cleanup_debt'])
        self.assertEqual(record['primary_failure_kind'], 'TimeoutError')
        self.assertEqual(record['cleanup_failures'], ['group observation: PermissionError'])
        self.assertNotIn('private command contents', output.getvalue())

    def exercise(self, *, kill_error=None, wait_error=None, rows='900 S\n', observe_error=None):
        events = []
        clock = [10.]
        def kill(group, sig):
            events.append(('kill', group, sig))
            if kill_error:
                raise kill_error
        def wait(**kw):
            events.append(('wait', kw['timeout']))
            if wait_error:
                raise wait_error
        def observe(*args, **kw):
            events.append(('observe', kw['timeout']))
            if observe_error:
                raise observe_error
            return rows.pop(0) if isinstance(rows, list) else rows
        process = Mock(pid=731)
        process.wait.side_effect = wait
        with patch.object(OWNER.os, 'killpg', side_effect=kill), \
                patch.object(OWNER.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(OWNER.time, 'sleep', side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                patch.object(OWNER.subprocess, 'check_output', side_effect=observe):
            try:
                OWNER.retire_group(process, 11)
            except RuntimeError:
                return events, True
        return events, False

    def test_last_positive_signal_precedes_sole_wait_and_read_only_observation(self):
        events, failed = self.exercise()
        self.assertFalse(failed)
        self.assertEqual(events, [('kill', 731, signal.SIGKILL), ('wait', 1), ('observe', .5)])

    def test_signal_wait_observer_failures_never_skip_other_finalizers(self):
        for kwargs in [dict(kill_error=OSError()), dict(wait_error=TimeoutError()),
                       dict(observe_error=PermissionError()), dict(rows='731 S\n'),
                       dict(observe_error=subprocess.TimeoutExpired('ps', .5))]:
            with self.subTest(kwargs=kwargs):
                events, failed = self.exercise(**kwargs)
                self.assertTrue(failed)
                self.assertEqual([e[0] for e in events[:3]], ['kill', 'wait', 'observe'])
                self.assertTrue(all(e[0] == 'observe' for e in events[3:]))

    def test_zombie_only_permission_error_requires_independent_observation(self):
        _, failed = self.exercise(kill_error=PermissionError(), rows='731 Z\n')
        self.assertFalse(failed)
        _, failed = self.exercise(kill_error=PermissionError(), rows='731 S\n')
        self.assertTrue(failed)

    def test_active_descendant_can_finish_after_final_signal_without_a_second_signal(self):
        events, failed = self.exercise(rows=['731 S\n', '900 S\n'])
        self.assertFalse(failed)
        self.assertEqual([e[0] for e in events], ['kill', 'wait', 'observe', 'observe'])

    def test_exit_observation_retains_wait(self):
        process = Mock(pid=731)
        with patch.object(OWNER.os, 'waitid', return_value=object()) as observe:
            self.assertTrue(OWNER.leader_exited(process))
        self.assertTrue(observe.call_args.args[2] & OWNER.os.WNOWAIT)
        process.wait.assert_not_called()
        process.poll.assert_not_called()

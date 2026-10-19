# SPDX-License-Identifier: BSD-3-Clause
"""Fake-only outer ownership and original-deadline tests; no native fixture."""
import importlib.util
import errno
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('catalog_campaign', Path(__file__).parents[1]/'catalog-campaign.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)


class Campaign(unittest.TestCase):
    def case(self, mode):
        now, signalled, reaped, seen, waits, inspections = [100.0], [], [False], [], [], []
        class Child:
            pid, returncode = 23456, None
            def wait(self, timeout):
                waits.append(timeout)
                reaped[0] = True
                if mode == 'wait-lost':
                    raise ChildProcessError('synthetic consumed root')
                if mode == 'wait-unknown':
                    raise TimeoutError('synthetic partially completed wait')
                if mode == 'wait-status':
                    self.returncode = 0
                    raise OSError('synthetic status without confirmed wait')
                self.returncode = 0
                return 0
        child = Child()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)/'attempt'
            def start(argv, **options):
                self.assertTrue(options['start_new_session'])
                self.assertEqual(set(options['env']), {'PATH','HOME','TMPDIR','LANG','LC_ALL','AERVIUM_CATALOG_OUTER'})
                binding = json.loads(options['env']['AERVIUM_CATALOG_OUTER'])
                self.assertEqual(binding, dict(origin=100.,work_end=7000.,cleanup_end=7270.,hard_end=7300.))
                if mode == 'start':
                    raise OSError('synthetic Start failure')
                (directory/'worker').mkdir()
                (directory/'worker'/'receipt.json').write_text(json.dumps(dict(passed=mode!='receipt')))
                return child
            def waitid(*args):
                inspections.append(args)
                if mode == 'raw-observer-failure':
                    raise PermissionError('synthetic raw observer unavailable')
                if mode == 'raw-observer-value':
                    raise ValueError('synthetic raw observer failure')
                if mode in ('lost', 'lost-status', 'raw-lost') or \
                        (mode == 'signal-lost' and len(inspections) > 1) or \
                        (mode == 'primary-then-lost' and len(inspections) > 1):
                    if mode == 'lost-status':
                        child.returncode = 0
                    if mode == 'raw-lost':
                        raise OSError(errno.ECHILD, 'synthetic lost reservation')
                    raise ChildProcessError('synthetic lost reservation')
                if mode == 'primary-then-lost':
                    raise ValueError('synthetic first failure')
                if mode == 'expire' and not signalled:
                    return None
                return object()
            def sleep(seconds):
                now[0] += min(1000,7001-now[0]) if mode=='expire' and now[0]<7001 else seconds
            def observe(group, timeout):
                self.assertFalse(reaped[0], 'post-reap group probe')
                seen.append(group)
                if mode == 'observer-unknown' or (mode == 'observer-transient' and len(seen) <= 3):
                    raise PermissionError('synthetic observer failure')
                if mode in ('signal-lost', 'primary-then-lost'):
                    return [(child.pid,'S')]
                if mode=='survivor':
                    return [(child.pid,'Z'),(99,'Z')]
                if mode in ('expire','raw-observer-failure','raw-observer-value') and not signalled:
                    return [(child.pid,'S')]
                return [(child.pid,'Z')]
            def owned_signal(group, number):
                self.assertFalse(reaped[0], 'post-reap signal')
                self.assertEqual(group,child.pid)
                signalled.append(number)
            with mock.patch.object(C.os,'killpg',side_effect=owned_signal):
                value=C.supervise(['fixed-worker'],directory,clock=lambda:now[0],launch=start,
                                  observe=observe,inspect_wait=waitid,sleep=sleep)
            self.assertEqual(value['passed'],mode=='success')
            self.assertEqual(value['context']['origin'],100.)
            expected = [signal.SIGTERM] if mode in ('expire','raw-observer-failure','raw-observer-value') else [signal.SIGKILL] if mode in ('survivor','observer-transient','observer-unknown') else []
            self.assertEqual(signalled,expected)
            if mode=='start':
                self.assertFalse(reaped[0]);self.assertEqual(seen,[])
            if mode=='survivor':
                self.assertFalse(reaped[0])
            if mode in ('lost','lost-status','raw-lost','signal-lost','primary-then-lost'):
                self.assertTrue(value['reservation_lost'])
                self.assertFalse(value['wait_attempted'])
                self.assertEqual(waits,[])
            if mode in ('wait-lost','wait-unknown','wait-status'):
                self.assertEqual(len(waits),1)
                self.assertTrue(value['wait_attempted'])
                self.assertEqual(value['reservation_lost'],mode=='wait-lost')
            failed_owner = mode in ('lost','lost-status','raw-lost','signal-lost','primary-then-lost',
                                    'wait-lost','wait-unknown','wait-status','survivor','observer-unknown')
            self.assertEqual(value['cleanup_debt'],failed_owner)
            if failed_owner:
                self.assertIs(C.LIVE[child.pid],child)
                self.assertFalse(value['owned_child_reaped'])
            else:
                self.assertNotIn(child.pid,C.LIVE)
            if mode == 'primary-then-lost':
                self.assertEqual(value['failure'],'ValueError')
                self.assertIn(dict(stage='group-retirement',failure='ChildProcessError'),value['cleanup_errors'])
            if mode == 'observer-transient':
                self.assertTrue(value['owned_child_reaped'])
                self.assertEqual(value['failure'],'PermissionError')
            if mode in ('raw-observer-failure','raw-observer-value'):
                self.assertTrue(value['owned_child_reaped'])
                self.assertEqual(len(waits),1)
                self.assertFalse(value['reservation_lost'])
                self.assertEqual(value['failure'],'PermissionError' if mode=='raw-observer-failure' else 'ValueError')
            self.assertEqual(json.loads((directory/'campaign.json').read_text()),json.loads(json.dumps(value)))
            C.LIVE.pop(child.pid,None)  # Only this synthetic retained test object.
            return value

    def test_success_proves_group_before_only_reap(self):self.case('success')
    def test_start_failure_has_no_signal_authority(self):self.case('start')
    def test_original_budget_expiry_cleans_without_reset(self):self.case('expire')
    def test_worker_receipt_failure_stays_failed(self):self.case('receipt')
    def test_surviving_descendant_never_passes(self):self.case('survivor')
    def test_lost_wnowait_reservation_never_signals_or_waits(self):self.case('lost')
    def test_stale_returncode_cannot_clear_lost_reservation(self):self.case('lost-status')
    def test_raw_echild_revokes_reservation(self):self.case('raw-lost')
    def test_loss_before_positive_call_revokes_fallback(self):self.case('signal-lost')
    def test_primary_failure_survives_later_reservation_loss(self):self.case('primary-then-lost')
    def test_actual_wait_loss_never_reopens_signal_or_wait(self):self.case('wait-lost')
    def test_partially_completed_wait_never_reopens_signal_or_wait(self):self.case('wait-unknown')
    def test_returned_status_without_confirmed_wait_remains_debt(self):self.case('wait-status')
    def test_transient_observer_failure_still_stops_and_joins(self):self.case('observer-transient')
    def test_unknown_observer_retains_failed_custody(self):self.case('observer-unknown')
    def test_raw_observer_error_cannot_suppress_stop_and_join(self):self.case('raw-observer-failure')
    def test_raw_observer_value_error_cannot_suppress_stop_and_join(self):self.case('raw-observer-value')
    def test_cleanup_deadline_crossing_preserves_failed_receipt(self):
        now=[100.];calls=[0]
        class Child:
            pid,returncode=23457,None
        def clock():
            calls[0]+=1
            if calls[0]>3:now[0]=7294.99+(calls[0]-4)*.02
            return now[0]
        def observe(*args):raise ValueError('synthetic proof unavailable')
        def sleep(seconds):self.assertGreaterEqual(seconds,0)
        with tempfile.TemporaryDirectory()as tmp, mock.patch.object(C.os,'killpg'):
            path=Path(tmp)/'attempt'
            result=C.supervise(['fake'],path,clock=clock,launch=lambda*a,**k:Child(),
                               observe=observe,inspect_wait=lambda*a:object(),sleep=sleep)
            self.assertFalse(result['passed']);self.assertTrue((path/'campaign.json').exists())
        C.LIVE.pop(23457,None)

    def test_scratch_alias_and_entry_cap_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'alias').symlink_to('/not-read')
            with self.assertRaises(ValueError):C.scratch_bytes(root)
            (root/'alias').unlink()
            with mock.patch.object(C,'MAX_FILES',0):
                (root/'one').write_text('x')
                with self.assertRaises(ValueError):C.scratch_bytes(root)

    def test_traversal_permission_error_is_not_empty_scratch(self):
        def failed_walk(root, **options):
            options['onerror'](PermissionError('synthetic unreadable subtree'))
            return iter(())
        with mock.patch.object(C.os,'walk',side_effect=failed_walk):
            with self.assertRaisesRegex(ValueError,'traversal unknown'):
                C.scratch_bytes(Path('/synthetic'))

    def test_concurrent_owned_file_removal_is_allowed(self):
        with mock.patch.object(C.os,'walk',return_value=[('/synthetic',[],['bootstrap.key'])]), \
                mock.patch.object(Path,'lstat',side_effect=FileNotFoundError):
            self.assertEqual(C.scratch_bytes(Path('/synthetic')),0)

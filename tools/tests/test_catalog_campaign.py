# SPDX-License-Identifier: BSD-3-Clause
"""Fake-only outer ownership and original-deadline tests; no native fixture."""
import importlib.util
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
        now, signalled, reaped, seen = [100.0], [], [False], []
        class Child:
            pid, returncode = 23456, None
            def wait(self, timeout):
                reaped[0] = True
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
                if mode == 'expire' and not signalled:
                    return None
                return object()
            def sleep(seconds):
                now[0] += min(1000,7001-now[0]) if mode=='expire' and now[0]<7001 else seconds
            def observe(group, timeout):
                self.assertFalse(reaped[0], 'post-reap group probe')
                seen.append(group)
                if mode=='survivor':
                    return [(child.pid,'Z'),(99,'Z')]
                if mode=='expire' and not signalled:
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
            expected = [signal.SIGTERM] if mode=='expire' else [signal.SIGKILL] if mode=='survivor' else []
            self.assertEqual(signalled,expected)
            if mode=='start':
                self.assertFalse(reaped[0]);self.assertEqual(seen,[])
            if mode=='survivor':
                self.assertFalse(reaped[0])
            return value

    def test_success_proves_group_before_only_reap(self):self.case('success')
    def test_start_failure_has_no_signal_authority(self):self.case('start')
    def test_original_budget_expiry_cleans_without_reset(self):self.case('expire')
    def test_worker_receipt_failure_stays_failed(self):self.case('receipt')
    def test_surviving_descendant_never_passes(self):self.case('survivor')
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

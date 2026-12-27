# SPDX-License-Identifier: BSD-3-Clause
"""Core #316: intercepted host composition; no child, SSH, key or native calls."""
import importlib.util
import contextlib
import io
import json
from pathlib import Path
import tempfile
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('collection_builder', Path(__file__).parents[1] / 'catalog-builder.py')
B = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B)
CAMPAIGN_SPEC = importlib.util.spec_from_file_location('collection_campaign', Path(__file__).parents[1] / 'catalog-campaign.py')
C = importlib.util.module_from_spec(CAMPAIGN_SPEC)
CAMPAIGN_SPEC.loader.exec_module(C)


class OriginalCollectionWall(unittest.TestCase):
    def run_case(self, *, start_delay=0, select_delay=0, deadline=103., stdin_deadline=101., output=b'public', data=b'frame\n',
                 close_delay=0, wait_delay=0):
        now, calls = [100.], []
        class Stream:
            def __init__(self, fd): self.fd, self.closed = fd, False
            def fileno(self): return self.fd
            def close(self):
                if self.fd == 10:
                    now[0] += close_delay
                self.closed = True
        child = SimpleNamespace(stdin=Stream(10), stdout=Stream(11), stderr=Stream(12), returncode=None)
        def wait(timeout):
            calls.append(('wait', timeout))
            now[0] += wait_delay
            child.returncode = 0
            return 0
        child.wait = wait
        reads = {11: [output, b''], 12: [b'']}
        class Selector:
            def __init__(self): self.rows = {}
            def __enter__(self): return self
            def __exit__(self, *_): return False
            def register(self, stream, event, buf): self.rows[stream.fd] = (stream, event, buf)
            def unregister(self, stream): del self.rows[stream.fd]
            def get_map(self): return self.rows
            def select(self, timeout):
                now[0] += select_delay
                return [(SimpleNamespace(fileobj=s, fd=s.fd, data=buf), event)
                        for s, event, buf in list(self.rows.values())]
        with tempfile.TemporaryDirectory() as tmp:
            c = B.Custody.__new__(B.Custody)
            c.work, c.limit, c.deadline, c.cleanup_deadline = Path(tmp), 8 << 20, 200., 215.
            c.terminal, c.uncertain, c.records = False, False, []
            def start(argv, **kwargs):
                calls.append(('start', argv)); now[0] += start_delay; return child
            c.start = start
            c.expire = lambda: calls.append(('expire',))
            def read(fd, _): return reads[fd].pop(0)
            def write(_fd, block): calls.append(('write', block)); return len(block)
            with patch.object(B.time, 'monotonic', side_effect=lambda: now[0]), \
                    patch.object(B.selectors, 'DefaultSelector', Selector), \
                    patch.object(B.os, 'set_blocking'), patch.object(B.os, 'read', side_effect=read), \
                    patch.object(B.os, 'write', side_effect=write):
                try:
                    value = c.run(['fixed-collection-entry'], data=data, seconds=30,
                                  deadline=deadline, stdin_deadline=stdin_deadline)
                    error = None
                except B.Refusal as exc:
                    value, error = None, exc
            return value, error, calls, c.uncertain, c.records

    def test_absolute_wall_is_captured_before_start_and_clean_eof(self):
        value, error, calls, uncertain, records = self.run_case(start_delay=.25)
        self.assertIsNone(error)
        self.assertEqual(value, (0, b'public', b''))
        self.assertEqual(calls[-1], ('wait', 2.75))
        self.assertEqual([c[0] for c in calls], ['start', 'write', 'wait'])
        self.assertFalse(uncertain)
        self.assertTrue(records[0]['joined'])

    def test_empty_input_closes_without_a_write_inside_original_wall(self):
        value, error, calls, uncertain, records = self.run_case(
            data=b'', output=b'', start_delay=.5, close_delay=.25, select_delay=.5)
        self.assertIsNone(error)
        self.assertEqual(value, (0, b'', b''))
        self.assertEqual([call[0] for call in calls], ['start', 'wait'])
        self.assertEqual(calls[-1], ('wait', 1.75))
        self.assertFalse(uncertain)
        self.assertTrue(records[0]['joined'])

    def test_empty_input_start_and_close_share_first_deadline(self):
        for start, close in ((1., 0), (.75, .25), (0, 1.01)):
            with self.subTest(start=start, close=close):
                value, error, calls, uncertain, records = self.run_case(
                    data=b'', output=b'', start_delay=start, close_delay=close)
                self.assertIsNone(value)
                self.assertRegex(str(error), 'command input deadline')
                self.assertEqual([call[0] for call in calls], ['start', 'expire', 'wait'])
                self.assertTrue(uncertain)
                self.assertFalse(records[0]['joined'])

    def test_empty_channel_join_at_outer_deadline_remains_a_failure(self):
        value, error, calls, uncertain, records = self.run_case(
            data=b'', output=b'', start_delay=.5, close_delay=.25, wait_delay=2.25)
        self.assertIsNone(value)
        self.assertRegex(str(error), 'command rejected')
        self.assertEqual(calls[-1], ('wait', 2.25))
        self.assertFalse(uncertain)
        self.assertTrue(records[0]['joined'])
        self.assertEqual(records[0]['exit'], 0)

    def test_expired_input_or_operation_wall_cannot_renew_after_start(self):
        for delay in (1.01, 3.01):
            with self.subTest(delay=delay):
                value, error, calls, uncertain, records = self.run_case(start_delay=delay)
                self.assertIsNone(value); self.assertIsNotNone(error)
                self.assertEqual([c[0] for c in calls], ['start', 'expire', 'wait'])
                self.assertTrue(uncertain); self.assertFalse(records[0]['joined'])

    def test_late_selector_cannot_write_after_original_input_wall(self):
        value, error, calls, uncertain, records = self.run_case(select_delay=1.01)
        self.assertIsNone(value); self.assertIsNotNone(error)
        self.assertEqual([c[0] for c in calls], ['start', 'expire', 'wait'])
        self.assertTrue(uncertain); self.assertFalse(records[0]['joined'])

    def test_foreign_deadline_refuses_before_acquisition(self):
        for deadline, first in ((100., 100.5), (131., 101.), (float('inf'), 101.),
                                (103., 104.), (103., True), (103., float('nan'))):
            with self.subTest(deadline=deadline, first=first):
                value, error, calls, _, records = self.run_case(deadline=deadline, stdin_deadline=first)
                self.assertIsNone(value); self.assertIsNotNone(error)
                self.assertEqual(calls, []); self.assertEqual(records, [])


class CollectionPhase(unittest.TestCase):
    def test_explicit_campaign_mode_carries_artifacts_into_original_worker(self):
        args = ['catalog-campaign.py', 'collect-full', '--images', '/unused/images',
                '--packages', '/unused/packages', '--private-output', '/unused/attempt',
                '--allowed-signers', '/unused/signers', '--collection-artifacts', '/unused/binaries']
        with patch.object(sys, 'argv', args), patch.object(C, 'supervise', return_value={'passed': True}) as own:
            C.main()
        argv, directory = own.call_args.args
        self.assertEqual(directory, Path('/unused/attempt'))
        self.assertEqual(argv[4], 'collect-full')
        self.assertEqual(argv[-2:], ['--collection-artifacts', '/unused/binaries'])
        self.assertIn('/unused/attempt/worker', argv)

    def test_invalid_mode_artifact_pair_never_acquires_outer_owner(self):
        args = ['catalog-campaign.py', 'collect-full', '--images', '/unused/images',
                '--packages', '/unused/packages', '--private-output', '/unused/attempt',
                '--allowed-signers', '/unused/signers']
        with patch.object(sys, 'argv', args), patch.object(C, 'supervise') as own, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as out: C.main()
        self.assertEqual(out.exception.code, 2)
        own.assert_not_called()

    def test_clean_collection_audit_uses_new_exclusive_fixed_artifact(self):
        class Guest(B.Guest):
            def command(self, script, **kwargs):
                self.script = script
                raise B.Refusal('intercepted before guest command')
        guest = Guest(None, None)
        with self.assertRaises(B.Refusal): guest.audit(final=True, collection=True)
        self.assertIn('/collection-vuln.xml', guest.script)
        self.assertIn('test ! -e ', guest.script)
        with self.assertRaises(B.Refusal): guest.audit(collection=True)

    def test_absent_profile_refuses_before_image_qemu_or_guest(self):
        # The real source gate, not a fabricated positive qualification token.
        module = B.collection_module()
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(B, 'host_binding', return_value={'sources': {}}), \
                    patch.object(B, 'collection_module', return_value=module), \
                    patch.object(B, 'archives', side_effect=AssertionError('archive acquisition')), \
                    patch.object(B, 'fixed_module', side_effect=AssertionError('VM acquisition')), \
                    patch.object(B, 'binding_unchanged', return_value=True):
                args = SimpleNamespace(mode='collect-full', private_output=Path(tmp) / 'attempt',
                                       allowed_signers=Path(tmp) / 'unused-signers',
                                       collection_artifacts=Path(tmp) / 'unused-artifacts')
                value = B.prepare(args)
                self.assertFalse(value['passed'])
                self.assertFalse(value['guest_booted'])
                self.assertEqual(value['commands'], [])
                self.assertIsNone(value['full_collection'])
                self.assertEqual(json.loads((args.private_output / 'receipt.json').read_text()), value)


if __name__ == '__main__':
    unittest.main()

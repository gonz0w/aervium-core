# SPDX-License-Identifier: BSD-3-Clause
"""Regression checks for private runtime audit leakage and incomplete outcomes."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

PATH = Path(__file__).resolve().parents[1] / 'operator_audit.py'
SPEC = importlib.util.spec_from_file_location('operator_audit', PATH)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class OperatorAuditTests(unittest.TestCase):
    def setUp(self):
        self.bundle = {'account': '000000000001', 'access_key_id': 'synthetic-private-key',
                       'secret_access_key': 'synthetic-private-secret'}
        self.event = {'time': '2026-10-03T12:00:00Z', 'request_id': '0' * 32,
                      'service': 'sts', 'action': 'GetCallerIdentity',
                      'account': self.bundle['account'], 'principal_id': 'AROA' + 'A' * 17,
                      'resource_id': 'AROA' + 'A' * 17, 'result': 'success',
                      'phase': 'result', 'latency_us': 12}

    def capture(self, *events):
        return audit.WARNING + b'\n' + b''.join(json.dumps(e).encode() + b'\n' for e in events)

    def test_valid_read_and_mutation_pairs(self):
        self.assertEqual(audit.audit_checks(self.capture(self.event), self.bundle), (True, True))
        first = {**self.event, 'action': 'AssumeRole', 'result': 'attempt', 'phase': 'attempt'}
        final = {**first, 'result': 'success', 'phase': 'result'}
        self.assertEqual(audit.audit_checks(self.capture(first, final), self.bundle), (True, True))
        self.assertEqual(audit.audit_checks(self.capture(first), self.bundle), (True, False))
        self.assertEqual(audit.audit_checks(self.capture(final), self.bundle), (True, False))
        self.assertEqual(audit.audit_checks(self.capture(final, first), self.bundle), (True, False))
        other = {**final, 'principal_id': 'AIDA' + 'A' * 17}
        self.assertEqual(audit.audit_checks(self.capture(first, other), self.bundle), (True, False))

    def test_leaks_in_any_field_and_raw_error_are_rejected(self):
        values = (self.bundle['secret_access_key'], self.bundle['access_key_id'],
                  'synthetic-private-session-canary', 'synthetic-private-token-canary',
                  'ASIA' + 'A' * 16, 'AKIA' + 'B' * 16)
        for value in values:
            with self.subTest(value=value):
                event = {**self.event, 'principal_id': self.event['principal_id'] + ':' + value}
                self.assertEqual(audit.audit_checks(self.capture(event), self.bundle), (False, False))
        for field, value in (('unapproved_field', 'raw-policy'), ('resource_id', 'display-name'),
                             ('action', 'caller-action'), ('code', 'raw-error')):
            event = {**self.event, field: value}
            self.assertEqual(audit.audit_checks(self.capture(event), self.bundle), (False, False))

    def test_malformed_unbounded_and_duplicate_records_fail_closed(self):
        for data in (b'', b'x' * ((16 << 20) + 1), b'raw stderr error\n', self.capture(self.event) + b'{}\n'):
            self.assertEqual(audit.audit_checks(data, self.bundle), (False, False))
        duplicate = json.dumps(self.event)[:-1] + ',"action":"AssumeRole"}'
        self.assertEqual(audit.audit_checks(audit.WARNING + b'\n' + duplicate.encode(), self.bundle), (False, False))
        for field, value in (('latency_us', -1), ('latency_us', True), ('request_id', 'not-an-id'),
                             ('time', 'invalid'), ('service', 'other'), ('account', '999999999999')):
            event = copy.deepcopy(self.event)
            event[field] = value
            self.assertEqual(audit.audit_checks(self.capture(event), self.bundle), (False, False))


if __name__ == '__main__':
    unittest.main()

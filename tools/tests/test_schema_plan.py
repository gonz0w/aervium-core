# SPDX-License-Identifier: BSD-3-Clause
"""Offline installer checks. All fault cases change only in-memory bytes."""
from collections import Counter
from contextlib import redirect_stderr
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('schema_plan', Path(__file__).resolve().parents[1] / 'check-schema-plan.py')
plan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(plan)


class SchemaPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.expected = plan.reviewed_steps()
        cls.source = plan.PLAN.read_bytes()

    def test_checkout_matches_reviewed_plan(self):
        plan.compare(self.source, self.expected)
        self.assertEqual(Counter(tag for tag, _ in self.expected), {
            b'CREATE SCHEMA': 5, b'CREATE TABLE': 18, b'CREATE FUNCTION': 2, b'CREATE INDEX': 2,
            b'ALTER DEFAULT PRIVILEGES': 4, b'GRANT': 65, b'REVOKE': 47,
            b'SET': 3, b'RESET': 3, b'INSERT 0 1': 1,
        })
        self.assertEqual([i for i, (_, sql) in enumerate(self.expected, 1)
                          if b'"{{database}}"' in sql], [1, 2, 8, 150])

    def test_every_statement_and_tag_is_checked_in_order(self):
        parts = self.source.split(plan.STEP)
        for number, original in enumerate(parts[1:], 1):
            tag, sql = original.split(b'\n', 1)
            for kind, altered in [('command tag', b'OTHER\n' + sql),
                                  ('statement', tag + b'\n' + sql.replace(b' ', b'  ', 1))]:
                with self.subTest(step=number, kind=kind):
                    parts[number] = altered
                    with self.assertRaisesRegex(plan.Mismatch, f'step {number} .*{kind} differs'):
                        plan.compare(plan.STEP.join(parts), self.expected)
            parts[number] = original

    def test_missing_duplicate_reordered_and_extra_steps(self):
        parts = self.source.split(plan.STEP)
        for changed in (parts[:-1], parts[:2] + parts[1:], parts + parts[-1:],
                        parts[:9] + [parts[10], parts[9]] + parts[11:]):
            with self.assertRaises(plan.Mismatch):
                plan.compare(plan.STEP.join(changed), self.expected)

    def test_pinned_inputs_and_design_drift(self):
        original = Path.read_bytes
        cases = [(f, b'\n', b'\r\n', 'digest differs')
                 for f in (plan.RECEIPT, plan.INVENTORY, plan.FIXTURE)]
        cases.extend([
            (plan.DOCS / 'bookkeeping-schema-v1.md', b'16777216\n    RETURNING',
             b'16777215\n    RETURNING', 'reserve_attempt'),
            (plan.DOCS / 'identity-state-schema-v1.md', b'CREATE UNIQUE INDEX live_session_slot',
             b'CREATE UNIQUE INDEX changed', 'live_session_slot'),
            (plan.DOCS / 'schema-manifest-v1.md', b'CREATE TABLE', b'CREATE TABLE extra();\nCREATE TABLE',
             'declaration count'),
        ])
        for target, before, after, reason in cases:
            def changed(path):
                data = original(path)
                return data.replace(before, after, 1) if path == target else data

            with self.subTest(source=target.name), patch.object(Path, 'read_bytes', changed):
                with self.assertRaisesRegex(plan.Mismatch, reason):
                    plan.reviewed_steps()

    def test_grant_drift_reports_location_without_sql(self):
        altered = self.source.replace(b'GRANT CONNECT', b'GRANT private_canary', 1)
        output = io.StringIO()
        with patch.object(plan, 'PLAN') as source, redirect_stderr(output):
            source.read_bytes.return_value = altered
            self.assertEqual(plan.main(), 1)
        self.assertEqual(output.getvalue(),
                         'M2 schema check failed: installer step 2 (GRANT, line 8) statement differs\n')

    def test_missing_plan_reports_only_the_expected_name(self):
        output = io.StringIO()
        with patch.object(Path, 'read_bytes', side_effect=OSError('private_canary')), redirect_stderr(output):
            self.assertEqual(plan.main(), 1)
        self.assertEqual(output.getvalue(), 'M2 schema check failed: schema_install.sql unavailable\n')

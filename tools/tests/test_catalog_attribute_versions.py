# SPDX-License-Identifier: BSD-3-Clause
"""Offline design controls for fresh 18.7 ordinary tables only. No live input."""
from pathlib import Path
import re
import runpy
from typing import NamedTuple
import unittest


def reviewed_columns():
    # The fixed v1 source uses four spaces and lowercase column names.
    # Constraints start uppercase. This is not a general SQL parser.
    plan = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'check-schema-plan.py'))
    keys = []
    for tag, sql in plan['reviewed_steps']():
        if tag != b'CREATE TABLE':
            continue
        table = sql.split()[2].decode('ascii')
        columns = re.findall(rb'^    ([a-z][a-z0-9_]*) ', sql, re.M)
        for ordinal, column in enumerate(columns, 1):
            keys.append((table, ordinal, column.decode('ascii')))
    return tuple(keys)


def peer_versions(expected, rows):
    """Synthetic rows hold a column key, array bounds and flat option values."""
    if len(rows) != len(expected):
        raise ValueError('coverage')
    remaining = set(expected)
    versions = {}
    for key, bounds, options in rows:
        if (type(key) is not tuple or len(key) != 3 or type(key[0]) is not str
                or type(key[1]) is not int or type(key[2]) is not str or key not in remaining):
            raise ValueError('column identity')
        remaining.remove(key)
        if (bounds != ((1, 1),) or any(type(n) is not int for n in bounds[0])
                or type(options) is not tuple or len(options) != 1):
            raise ValueError('array shape')
        option = options[0]
        if type(option) is not str or not re.fullmatch(r'pg_attver=[1-9][0-9]{0,19}', option):
            raise ValueError('version spelling')
        number = int(option.split('=')[1])
        if number >= 1 << 64:
            raise ValueError('version range')
        if versions.setdefault(key[0], number) != number:
            raise ValueError('table disagreement')
    return versions


def check_installation(expected, runtime, migrator):
    # Discard the private map only after comparing both complete peer inputs.
    if peer_versions(expected, runtime) != peer_versions(expected, migrator):
        raise ValueError('peer disagreement')


class AttributeVersionProposal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = reviewed_columns()
        cls.tables = sorted({key[0] for key in cls.keys})

    def rows(self, start):
        versions = {table: start + i for i, table in enumerate(self.tables)}
        return [(key, ((1, 1),), (f'pg_attver={versions[key[0]]}',)) for key in self.keys]

    def test_separate_installations_and_peer_order(self):
        self.assertEqual((len(self.tables), len(self.keys), len(set(self.keys))), (18, 156, 156))
        for start in (1, (1 << 64) - 18):
            rows = self.rows(start)
            check_installation(self.keys, rows, rows[::-1])
        # Equal values on different tables are permitted.
        shared = [(key, ((1, 1),), ('pg_attver=1',)) for key in self.keys]
        check_installation(self.keys, shared, shared)

    def test_changed_column_or_repeated_key_at_every_position(self):
        rows = self.rows(1)
        for i, (key, bounds, _) in enumerate(rows):
            changed = rows.copy()
            changed[i] = (key, bounds, ('pg_attver=999',))
            with self.assertRaisesRegex(ValueError, 'table disagreement'):
                peer_versions(self.keys, changed)
            changed[i] = rows[i - 1]
            with self.assertRaisesRegex(ValueError, 'column identity'):
                peer_versions(self.keys, changed)

    def test_valid_but_different_peer_versions(self):
        runtime = self.rows(1)
        other = self.rows(100)
        for table in self.tables:
            migrator = [other[i] if row[0][0] == table else row for i, row in enumerate(runtime)]
            with self.assertRaisesRegex(ValueError, 'peer disagreement'):
                check_installation(self.keys, runtime, migrator)
        # The same multiset of versions can also be attached to the wrong tables.
        first, second = self.tables[:2]
        swapped = {first: 'pg_attver=2', second: 'pg_attver=1'}
        migrator = [(key, bounds, (swapped.get(key[0], opts[0]),)) for key, bounds, opts in runtime]
        with self.assertRaisesRegex(ValueError, 'peer disagreement'):
            check_installation(self.keys, runtime, migrator)

    def test_numeric_aliases_cannot_replace_integer_metadata(self):
        rows = self.rows(1)
        (table, ordinal, name), bounds, opts = rows[0]
        self.assertEqual(ordinal, 1)
        for alias in (True, 1.0):
            # Python treats these as equal to 1 in both tuple and set comparisons.
            with self.assertRaisesRegex(ValueError, 'column identity'):
                peer_versions(self.keys, [((table, alias, name), bounds, opts)] + rows[1:])
            for shape in (((alias, 1),), ((1, alias),)):
                with self.assertRaisesRegex(ValueError, 'array shape'):
                    peer_versions(self.keys, [(self.keys[0], shape, opts)] + rows[1:])

    def test_printable_worker_text_still_requires_version_validation(self):
        # Use complete uniform tables so a refusal cannot come from drift.
        def observe(value):
            rows = [(key, ((1, 1),), (value,)) for key in self.keys]
            return peer_versions(self.keys, rows)

        for legacy in (True, False, 't', 'f', 'true', 'false'):
            with self.assertRaisesRegex(ValueError, 'version spelling'):
                observe(legacy)

        # Use lexical comparison at fixed width as an independent range oracle.
        maximum = '18446744073709551615'
        prefix = 'pg_attver='
        option = prefix + maximum
        for index, original in enumerate(option):
            for replacement in map(chr, range(32, 127)):
                if replacement == original:
                    continue
                changed = option[:index] + replacement + option[index + 1:]
                digits = changed[len(prefix):]
                with self.subTest(index=index, replacement=replacement):
                    if not changed.startswith(prefix) or not digits.isdecimal() or digits[0] == '0':
                        with self.assertRaisesRegex(ValueError, 'version spelling'):
                            observe(changed)
                    elif digits > maximum:
                        with self.assertRaisesRegex(ValueError, 'version range'):
                            observe(changed)
                    else:
                        self.assertEqual(observe(changed), dict.fromkeys(self.tables, int(digits)))

    def test_missing_extra_and_malformed_observations(self):
        rows = self.rows(1)
        key, bounds, opts = rows[0]
        for bad in (rows[:-1], rows + [rows[0]], []):
            with self.assertRaisesRegex(ValueError, 'coverage'):
                check_installation(self.keys, rows, bad)
        table, ordinal, column = key
        for foreign in (('other.table', ordinal, column), (table, 0, column), (table, ordinal, 'other')):
            with self.assertRaisesRegex(ValueError, 'column identity'):
                peer_versions(self.keys, [(foreign, bounds, opts)] + rows[1:])
        for shape in (None, (), ((0, 0),), ((1, 2),), ((1, 1), (1, 1))):
            with self.assertRaisesRegex(ValueError, 'array shape'):
                peer_versions(self.keys, [(key, shape, opts)] + rows[1:])
        for invalid in (None, (), (None,), opts * 2, opts + ('other=1',), ('PG_ATTVER=1',),
                        ('other=1',), ('pg_attver=1,other=1',)):
            with self.assertRaisesRegex(ValueError, 'array shape|version spelling'):
                peer_versions(self.keys, [(key, bounds, invalid)] + rows[1:])
        for suffix in ('', '0', '01', '-1', '+1', '1.0', '1e0', ' 1', '1\n', '１', str(1 << 64), '9' * 21):
            with self.assertRaisesRegex(ValueError, 'version spelling|version range'):
                peer_versions(self.keys, [(key, bounds, ('pg_attver=' + suffix,))] + rows[1:])


class Observation(NamedTuple):
    owner: object
    session: str
    descriptor: bytes
    rows: tuple


def joined_pair(expected, slots, observations):
    """Model two original joined owners. Slot identity stands for retained custody."""
    if len(slots) != 2 or slots[0] is slots[1] or len(observations) != 2:
        raise ValueError('owner count')
    for slot, peer, observation in zip(slots, ('runtime', 'migrator'), observations):
        if slot is None or observation.owner is not slot or observation.session != peer:
            raise ValueError('owner binding')
    runtime, migrator = observations
    check_installation(expected, runtime.rows, migrator.rows)
    return runtime.descriptor, migrator.descriptor


class JoinedOwnerProposal(unittest.TestCase):
    def setUp(self):
        self.keys = reviewed_columns()
        self.slots = (object(), object())
        rows = tuple((key, ((1, 1),), ('pg_attver=1',)) for key in self.keys)
        self.runtime = Observation(self.slots[0], 'runtime', b'stable', rows)
        self.migrator = Observation(self.slots[1], 'migrator', b'stable', rows[::-1])

    def test_matching_descriptors_do_not_prove_version_agreement(self):
        pair = (self.runtime, self.migrator)
        self.assertEqual(joined_pair(self.keys, self.slots, pair), (b'stable', b'stable'))
        # Both local validations pass. Only the private comparison can see drift.
        other = tuple((key, bounds, ('pg_attver=2',)) for key, bounds, _ in self.migrator.rows)
        with self.assertRaisesRegex(ValueError, 'peer disagreement'):
            joined_pair(self.keys, self.slots, (self.runtime, self.migrator._replace(rows=other)))
        with self.assertRaisesRegex(ValueError, 'coverage'):
            joined_pair(self.keys, self.slots, (self.runtime, self.migrator._replace(rows=other[:-1])))

    def test_crossed_repeated_missing_and_foreign_owners(self):
        a, b = self.runtime, self.migrator
        for pair in ((b, a), (a, a), (a, b._replace(owner=object())),
                     (a, b._replace(session='runtime')), (a._replace(owner=object()), b)):
            with self.assertRaisesRegex(ValueError, 'owner binding'):
                joined_pair(self.keys, self.slots, pair)
        with self.assertRaisesRegex(ValueError, 'owner binding'):
            joined_pair(self.keys, (a.owner, None), (a, b._replace(owner=None)))
        for pair in ((), (a,), (a, b, b)):
            with self.assertRaisesRegex(ValueError, 'owner count'):
                joined_pair(self.keys, self.slots, pair)
        with self.assertRaisesRegex(ValueError, 'owner count'):
            joined_pair(self.keys, (a.owner, a.owner), (a, b._replace(owner=a.owner)))


def check_installed_span(expected, role, descriptor, original, bookkeeping, fresh):
    """Check one invented C13 trace. Each fresh observation follows rollback."""
    if role not in ('postgres', 'aervium_runtime') or original.session != role:
        raise ValueError('guard role')
    if original.owner is None or bookkeeping is None or original.owner is bookkeeping:
        raise ValueError('connection identity')
    if original.descriptor != descriptor:
        raise ValueError('original descriptor')
    baseline = peer_versions(expected, original.rows)
    checked = False
    for snapshot, rolled_back in fresh:
        if rolled_back is not True:
            raise ValueError('fresh cleanup')
        if snapshot.owner is not bookkeeping or snapshot.session != role:
            raise ValueError('fresh binding')
        if snapshot.descriptor != descriptor:
            raise ValueError('fresh descriptor')
        if peer_versions(expected, snapshot.rows) != baseline:
            raise ValueError('version drift')
        checked = True
    if not checked:
        raise ValueError('missing pre-use check')


class InstalledVersionProposal(unittest.TestCase):
    def setUp(self):
        self.keys = reviewed_columns()
        self.tables = sorted({key[0] for key in self.keys})
        self.rows = tuple((key, ((1, 1),), ('pg_attver=1',)) for key in self.keys)
        self.original = Observation(object(), 'aervium_runtime', b'expected', self.rows)
        self.fresh = self.original._replace(owner=object(), rows=self.rows[::-1])

    def check(self, trace, original=None):
        check_installed_span(self.keys, 'aervium_runtime', b'expected',
                             original or self.original, self.fresh.owner, trace)

    def test_each_fresh_snapshot_uses_the_original_versions(self):
        good = (self.fresh, True)
        self.check([good, good])
        for table in self.tables:
            # Every column on one table changes together. Local validation
            # still passes, and the symbolic descriptor stays unchanged.
            rows = tuple((key, bounds, ('pg_attver=2',) if key[0] == table else opts)
                         for key, bounds, opts in self.fresh.rows)
            changed = (self.fresh._replace(rows=rows), True)
            for prefix in ([], [good]):
                with self.assertRaisesRegex(ValueError, 'version drift'):
                    self.check(prefix + [changed, good])

    def test_original_and_fresh_checks_are_independent(self):
        a, b = self.original, self.fresh
        for role in ('postgres', 'aervium_runtime'):
            check_installed_span(self.keys, role, b'expected', a._replace(session=role),
                                 b.owner, [(b._replace(session=role), True)])
        for field, value, initial, later in (
                ('owner', None, 'connection identity', 'fresh binding'),
                ('session', 'postgres', 'guard role', 'fresh binding'),
                ('descriptor', b'other', 'original descriptor', 'fresh descriptor'),
                ('rows', self.rows[:-1], 'coverage', 'coverage')):
            with self.assertRaisesRegex(ValueError, initial):
                self.check([(b, True)], a._replace(**{field: value}))
            with self.assertRaisesRegex(ValueError, later):
                self.check([(b, True), (b._replace(**{field: value}), True)])
        with self.assertRaisesRegex(ValueError, 'connection identity'):
            self.check([(b, True)], b)
        with self.assertRaisesRegex(ValueError, 'fresh binding'):
            self.check([(a, True)])
        with self.assertRaisesRegex(ValueError, 'guard role'):
            check_installed_span(self.keys, 'aervium_migrator', b'expected',
                                 a._replace(session='aervium_migrator'), b.owner,
                                 [(b._replace(session='aervium_migrator'), True)])

    def test_failed_cleanup_stops_the_trace(self):
        with self.assertRaisesRegex(ValueError, 'missing pre-use check'):
            self.check([])
        for status in (False, None, 1):
            def trace():
                yield self.fresh, True
                yield self.fresh, status
                self.fail('continued after uncertain rollback')

            with self.assertRaisesRegex(ValueError, 'fresh cleanup'):
                self.check(trace())

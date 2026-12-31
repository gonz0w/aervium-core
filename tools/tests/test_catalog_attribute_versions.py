# SPDX-License-Identifier: BSD-3-Clause
"""Offline design controls for fresh 18.7 ordinary tables only. No live input."""
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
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


def project_option(bounds, options):
    """Offline CASE model. Preserve the row with a null cell on refusal."""
    if (bounds != ((1, 1),) or any(type(n) is not int for n in bounds[0])
            or type(options) is not tuple or len(options) != 1):
        return None
    text = options[0]
    prefix = 'pg_attver='
    if (type(text) is not str or not 11 <= len(text) <= 30
            or not text.isascii() or not text.startswith(prefix)):
        return None
    digits = text[len(prefix):]
    if not digits.isdigit() or digits[0] == '0':
        return None
    if len(digits) == 20 and digits > '18446744073709551615':
        return None
    return text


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

    def test_projection_never_selects_a_valid_element_from_a_bad_array(self):
        valid = 'pg_attver=1'
        for bounds, options in (
                (None, None), ((), ()), (((1, 1),), (None,)),
                (((1, 2),), (valid, valid)), (((1, 2),), (valid, None)),
                (((0, 1),), ('other=1', valid)), (((1, 2),), (valid, 'other=1')),
                (((0, 0),), (valid,)), (((1, 1), (1, 1)), (valid,)),
                (((True, 1),), (valid,)), (((1, 1.0),), (valid,)),
                (((1, 1),), (valid, valid)), (((1, 2),), (valid,))):
            with self.subTest(bounds=bounds, options=options):
                self.assertIsNone(project_option(bounds, options))

    def test_projection_preserves_only_bounded_canonical_text(self):
        bounds = ((1, 1),)
        for power in range(21):
            for delta in (-1, 0, 1):
                number = 10 ** power + delta
                value = f'pg_attver={number}'
                expected = value if 0 < number < 1 << 64 else None
                self.assertEqual(project_option(bounds, (value,)), expected)
        for suffix in ('', '01', '+1', '1 ', '1\n', '1\x00', '１', '9' * 4096,
                       '18446744073709551616', '1,other=1'):
            self.assertIsNone(project_option(bounds, ('pg_attver=' + suffix,)))
        self.assertIsNone(project_option(bounds, ('PG_ATTVER=1',)))

    def test_projection_preserves_rows_and_refuses_null_before_peer_comparison(self):
        rows = self.rows((1 << 64) - 18)

        def project(source):
            return [(key, ((1, 1),), (project_option(bounds, opts),))
                    for key, bounds, opts in source]

        self.assertEqual(project(rows), rows)
        check_installation(self.keys, rows, project(rows[::-1]))
        for i, (key, _, options) in enumerate(rows):
            changed = rows.copy()
            changed[i] = key, ((1, 2),), options + ('other=1',)
            projected = project(changed)
            self.assertEqual(projected[i], (key, ((1, 1),), (None,)))
            with self.assertRaisesRegex(ValueError, 'version spelling'):
                check_installation(self.keys, rows, projected)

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
                    projected = project_option(((1, 1),), (changed,))
                    if not changed.startswith(prefix) or not digits.isdecimal() or digits[0] == '0':
                        self.assertIsNone(projected)
                        with self.assertRaisesRegex(ValueError, 'version spelling'):
                            observe(changed)
                    elif digits > maximum:
                        self.assertIsNone(projected)
                        with self.assertRaisesRegex(ValueError, 'version range'):
                            observe(changed)
                    else:
                        self.assertEqual(projected, changed)
                        self.assertEqual(observe(changed), dict.fromkeys(self.tables, int(digits)))

    def test_installed_text_requires_exact_ascii_before_comparison(self):
        # A bounded installed text cell can still contain control characters
        # or non-ASCII text. Keep every example within the 30-byte limit.
        rows = self.rows(1)
        key, bounds, _ = rows[0]
        valid = 'pg_attver=1'
        for char in map(chr, [*range(32), 127, 160, 0x200b, 0x2028, 0xfeff]):
            for at in range(len(valid) + 1):
                value = valid[:at] + char + valid[at:]
                with self.subTest(codepoint=ord(char), at=at):
                    self.assertLessEqual(len(value.encode('utf-8')), 30)
                    with self.assertRaisesRegex(ValueError, 'version spelling'):
                        peer_versions(self.keys, [(key, bounds, (value,))] + rows[1:])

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


# Test-only alternative for the original private owner pipes. The table order
# is fixed by this proposal, never supplied by an observation.
PRIVATE_HEADER = struct.Struct('>4sBI18Q')
OWNER_LIMIT = 4 << 20


def private_frame(expected, observation):
    # Bind AV01 positions to the reviewed schema even if both peers drift.
    manifest = json.dumps(sorted(expected), separators=(',', ':')).encode('ascii')
    reviewed = 'fd3861b2572984fbb1f89f83dadada7bb2a7873a951ff35553b72154ab9a3616'
    if hashlib.sha256(manifest).hexdigest() != reviewed:
        raise ValueError('AV01 schema')
    versions = peer_versions(expected, observation.rows)
    data = observation.descriptor
    if type(data) is not bytes or not 0 < len(data) <= OWNER_LIMIT - PRIVATE_HEADER.size:
        raise ValueError('owner size')
    slot = ('runtime', 'migrator').index(observation.session)
    return PRIVATE_HEADER.pack(b'AV01', slot, len(data),
                               *(versions[name] for name in sorted(versions))) + data


def private_pair(slots, deliveries, validate):
    # The owner handle comes from the controller, outside the untrusted bytes.
    if len(slots) != 2 or slots[0] is slots[1] or len(deliveries) != 2:
        raise ValueError('owner count')
    public = []
    baseline = None
    for index, (owner, data) in enumerate(deliveries):
        if owner is None or owner is not slots[index]:
            raise ValueError('owner binding')
        if type(data) is not bytes or not PRIVATE_HEADER.size < len(data) <= OWNER_LIMIT:
            raise ValueError('owner size')
        tag, slot, size, *versions = PRIVATE_HEADER.unpack_from(data)
        if (tag != b'AV01' or slot != index or size != len(data) - PRIVATE_HEADER.size
                or 0 in versions):
            raise ValueError('owner header')
        descriptor = data[PRIVATE_HEADER.size:]
        if validate(descriptor) is not True:
            raise ValueError('owner descriptor')
        if index == 0:
            baseline = versions
        elif versions != baseline:
            raise ValueError('peer disagreement')
        public.append(descriptor)
    return tuple(public)


class JoinedOwnerProposal(unittest.TestCase):
    def setUp(self):
        self.keys = reviewed_columns()
        self.slots = (object(), object())
        rows = tuple((key, ((1, 1),), ('pg_attver=1',)) for key in self.keys)
        self.runtime = Observation(self.slots[0], 'runtime', b'stable', rows)
        self.migrator = Observation(self.slots[1], 'migrator', b'stable', rows[::-1])

    def test_private_frame_rejects_consistent_schema_drift(self):
        table, ordinal, column = self.keys[0]
        renamed = tuple((name + '_new' if name == table else name, position, label)
                        for name, position, label in self.keys)
        relabeled = ((table, ordinal, column + '_new'),) + self.keys[1:]
        for keys in (renamed, relabeled):
            rows = tuple((key, ((1, 1),), ('pg_attver=1',)) for key in keys)
            check_installation(keys, rows, rows)
            with self.assertRaisesRegex(ValueError, 'AV01 schema'):
                private_frame(keys, self.runtime._replace(rows=rows))

    def test_private_frames_bind_order_and_withhold_versions(self):
        tables = sorted({key[0] for key in self.keys})
        versions = {name: (1 << 64) - 1 - i for i, name in enumerate(tables)}
        rows = tuple((key, bounds, (f'pg_attver={versions[key[0]]}',))
                     for key, bounds, _ in self.runtime.rows)
        first = private_frame(self.keys, self.runtime._replace(rows=rows))
        second = private_frame(self.keys, self.migrator._replace(rows=rows[::-1]))
        self.assertEqual(first[9:153], b''.join(n.to_bytes(8, 'big') for n in versions.values()))
        self.assertEqual(first[:9], b'AV01\x00\x00\x00\x00\x06')
        self.assertEqual(second[:5], b'AV01\x01')

        def compare(a, b):
            return private_pair(self.slots, tuple(zip(self.slots, (a, b))), lambda d: d == b'stable')

        self.assertEqual(compare(first, second), (b'stable', b'stable'))
        for offset in range(9, 153, 8):
            with self.subTest(offset=offset):
                for number, reason in ((0, 'owner header'), (1, 'peer disagreement')):
                    changed = second[:offset] + int.to_bytes(number, 8, 'big') + second[offset + 8:]
                    with self.assertRaisesRegex(ValueError, reason):
                        compare(first, changed)
        # Reordering two versions preserves the set of values.
        swapped = second[:9] + second[17:25] + second[9:17] + second[25:]
        with self.assertRaisesRegex(ValueError, 'peer disagreement'):
            compare(first, swapped)
        with self.assertRaisesRegex(ValueError, 'owner header'):
            compare(first, second[:5] + bytes(4) + second[9:])
        with self.assertRaisesRegex(ValueError, 'owner descriptor'):
            compare(first[:-1] + b'x', second)
        for bad in (first, b'stable', b'AV02' + second[4:], second + b'x',
                    second + second, second[:-1] + b'x'):
            with self.assertRaises(ValueError):
                compare(first, bad)
        for cut in range(len(second)):
            with self.assertRaises(ValueError):
                compare(first, second[:cut])
        a, b = self.slots
        for deliveries in ((), ((a, first),), ((a, first), (a, second)),
                           ((b, first), (a, second)), ((a, first), (b, second), (b, second))):
            with self.assertRaises(ValueError):
                private_pair(self.slots, deliveries, lambda d: True)

    def test_private_output_keeps_each_owners_descriptor(self):
        # Distinct placeholders make a swap or repeated public result observable.
        expected = (b'runtime result', b'migrator result')
        owners = (self.runtime, self.migrator)
        deliveries = tuple((peer.owner, private_frame(self.keys, peer._replace(descriptor=data)))
                           for peer, data in zip(owners, expected))
        self.assertEqual(private_pair(self.slots, deliveries, lambda d: d in expected), expected)

    def test_private_frame_shares_existing_owner_budget(self):
        limit = OWNER_LIMIT - 153
        first = private_frame(self.keys, self.runtime._replace(descriptor=b'x' * limit))
        self.assertEqual(len(first), OWNER_LIMIT)
        for invalid in (b'', b'x' * (limit + 1)):
            with self.assertRaisesRegex(ValueError, 'owner size'):
                private_frame(self.keys, self.runtime._replace(descriptor=invalid))
        a, b = self.slots
        with self.assertRaisesRegex(ValueError, 'owner size'):
            private_pair(self.slots, ((a, first + b'x'), (b, first)), lambda d: True)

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


class Installation(NamedTuple):
    fixture: object
    roles: tuple
    slots: tuple
    deliveries: tuple
    cleaned: bool


PROTECTED = ('aervium_bookkeeping_executor', 'aervium_migrator',
             'aervium_runtime', 'aervium_storage_owner')


def compare_installations(first, second, expected):
    """Offline RS01 proposal. Handles stand for original private custody."""
    if first.fixture is None or second.fixture is None or first.fixture is second.fixture:
        raise ValueError('fixture identity')
    if type(expected) is not bytes or not expected:
        raise ValueError('missing expectation')
    owners = []
    previous = {}
    for sample in (first, second):
        if sample.cleaned is not True:
            raise ValueError('installation cleanup')
        for owner in sample.slots:
            if any(owner is seen for seen in owners):
                raise ValueError('owner reuse')
            owners.append(owner)
        if len(sample.roles) != len(PROTECTED):
            raise ValueError('role count')
        current = {}
        for row in sample.roles:
            if type(row) is not tuple or len(row) != 2:
                raise ValueError('role linkage')
            name, oid = row
            if type(name) is not str or name not in PROTECTED or name in current:
                raise ValueError('role identity')
            if type(oid) is not int or not 0 < oid < 1 << 32 or oid in current.values():
                raise ValueError('role linkage')
            if previous.get(name) == oid:
                raise ValueError('unchanged role')
            current[name] = oid
        # Each pair must agree internally. Do not compare versions across fixtures.
        private_pair(sample.slots, sample.deliveries, lambda data: data == expected)
        previous = current


class InstallationComparisonProposal(unittest.TestCase):
    def setUp(self):
        self.keys = reviewed_columns()
        self.first = self.sample(20000, 1)
        self.second = self.sample(30000, (1 << 64) - 1)

    def sample(self, start, version):
        roles = tuple((name, start + i) for i, name in enumerate(PROTECTED))
        slots = object(), object()
        rows = tuple((key, ((1, 1),), (f'pg_attver={version}',)) for key in self.keys)
        deliveries = []
        for owner, session in zip(slots, ('runtime', 'migrator')):
            observation = Observation(owner, session, b'stable', rows)
            deliveries.append((owner, private_frame(self.keys, observation)))
        return Installation(object(), roles, slots, tuple(deliveries), True)

    def test_compare_by_role_and_keep_versions_local(self):
        fixture = Path(__file__).resolve().parents[2] / 'internal/catalogroles/testdata/role-slice.json'
        self.assertEqual(tuple(role['name'] for role in json.loads(fixture.read_bytes())['roles']), PROTECTED)
        for second in (self.second, self.sample(30000, 1)):
            reversed_roles = second._replace(roles=second.roles[::-1])
            self.assertIsNone(compare_installations(self.first, reversed_roles, b'stable'))
        # All four numbers recur, but each belongs to a different role.
        roles = self.first.roles
        rotated = tuple((name, roles[i - 1][1]) for i, (name, _) in enumerate(roles))
        self.assertIsNone(compare_installations(self.first, self.second._replace(roles=rotated), b'stable'))
        for i in range(4):
            roles = list(self.second.roles)
            roles[i] = self.first.roles[i]
            with self.assertRaisesRegex(ValueError, 'unchanged role'):
                compare_installations(self.first, self.second._replace(roles=roles[::-1]), b'stable')

    def test_refuse_ambiguous_private_linkage(self):
        roles = self.second.roles
        invalid = [(None,) + roles[1:], roles[:-1], roles + roles[:1], (roles[1],) + roles[1:],
                   (('foreign', 30000),) + roles[1:]]
        for oid in (None, True, 1.0, -1, 0, 1 << 32, roles[1][1]):
            invalid.append(((roles[0][0], oid),) + roles[1:])
        for changed in invalid:
            with self.assertRaisesRegex(ValueError, '^role (count|identity|linkage)$'):
                compare_installations(self.first, self.second._replace(roles=changed), b'stable')

    def test_refuse_crossed_or_incomplete_installations(self):
        a, b = self.first, self.second
        for bad in (b._replace(fixture=a.fixture), b._replace(fixture=None),
                    b._replace(cleaned=False), b._replace(cleaned=1),
                    b._replace(slots=a.slots, deliveries=a.deliveries),
                    b._replace(deliveries=a.deliveries)):
            with self.assertRaises(ValueError):
                compare_installations(a, bad, b'stable')
        with self.assertRaisesRegex(ValueError, 'installation cleanup'):
            compare_installations(a._replace(cleaned=False), b, b'stable')
        for expected in (None, b'', b'foreign'):
            with self.assertRaises(ValueError):
                compare_installations(a, b, expected)
        for i in range(2):
            for offset, reason in ((PRIVATE_HEADER.size - 1, 'peer disagreement'), (-1, 'owner descriptor')):
                deliveries = list(b.deliveries)
                owner, data = deliveries[i]
                changed = bytearray(data)
                changed[offset] ^= 1
                deliveries[i] = owner, bytes(changed)
                with self.assertRaisesRegex(ValueError, reason):
                    compare_installations(a, b._replace(deliveries=deliveries), b'stable')
                with self.assertRaisesRegex(ValueError, reason):
                    compare_installations(b._replace(deliveries=deliveries), a, b'stable')

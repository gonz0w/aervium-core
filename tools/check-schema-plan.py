#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Check the fixed M2 v1 installer against reviewed source, without running SQL."""
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / 'docs/milestones/M2-bootstrap-control-plane'
PLAN = ROOT / 'internal/statecontrol/schema_install.sql'
RECEIPT = DOCS / 'schema-native-fixture-receipt-2026-10-12.json'
RECEIPT_SHA256 = 'd57c9d503c5cabfa07bd3b762ef42e7a5b92b2c6d744f84ca6372077d9ce6334'
INVENTORY = DOCS / 'schema-source-inventory-v1.json'
FIXTURE = DOCS / 'schema-native-fixture-v1/install.psql'
STEP = b'\n-- schema-step: '


class Mismatch(ValueError):
    """Only fixed labels and names from pinned inputs may reach diagnostics."""


def read(path, expected=None):
    try:
        data = path.read_bytes()
    except OSError:
        raise Mismatch(f'{path.name} unavailable') from None
    if expected and hashlib.sha256(data).hexdigest() != expected:
        raise Mismatch(f'{path.name} digest differs from reviewed v1')
    return data


def declarations(inventory):
    """Recover whole declarations, including semicolons inside function bodies."""
    by_header = {}
    for source in sorted({obj['source'] for obj in inventory['objects']}):
        objects = [obj for obj in inventory['objects'] if obj['source'] == source]
        blocks = re.findall(rb'^```sql\n(.*?)^```$', read(DOCS / source), re.M | re.S)
        statements = [part.rstrip(b'\n') for block in blocks
                      for part in re.split(rb'(?=^CREATE )', block, flags=re.M)
                      if part.startswith(b'CREATE ')]
        if len(statements) != len(objects):
            raise Mismatch(f'{source} declaration count differs')
        for obj, sql in zip(objects, statements):
            if hashlib.sha256(sql).hexdigest() != obj['declaration_sha256']:
                raise Mismatch(f"{source} expected declaration for {obj['name']}")
            by_header[sql.split(b'\n', 1)[0]] = sql
    return by_header


def command_tag(sql):
    if sql.startswith(b'CREATE UNIQUE INDEX '):
        return b'CREATE INDEX'
    if sql.startswith(b'CREATE '):
        return b' '.join(sql.split(None, 2)[:2])
    if sql.startswith(b'ALTER DEFAULT PRIVILEGES '):
        return b'ALTER DEFAULT PRIVILEGES'
    if sql.startswith(b'INSERT '):
        return b'INSERT 0 1'
    return sql.split(None, 1)[0]


def reviewed_steps():
    receipt = json.loads(read(RECEIPT, RECEIPT_SHA256))
    inventory = json.loads(read(INVENTORY, receipt['source_inventory_sha256']))
    fixture = read(FIXTURE, receipt['artifacts']['install.psql'])
    remaining = declarations(inventory)
    schemas = []
    # The pinned fixture alone creates roles and controls the transaction.
    # Its shared plan starts with the first database REVOKE and ends before COMMIT.
    body = fixture[fixture.index(b"SELECT format('REVOKE ALL ON DATABASE "):]
    body = body.removesuffix(b'COMMIT;\n')
    steps = []
    while body:
        line = body.partition(b'\n')[0]
        # Only reviewed declarations span multiple lines in this fixture.
        statement = remaining.pop(line, line)
        if not body.startswith(statement + b'\n'):
            raise Mismatch(f'fixture declaration differs at step {len(steps) + 1}')
        body = body[len(statement) + 1:].lstrip(b'\n')
        if statement.startswith(b'CREATE SCHEMA '):
            schemas.append(statement[len(b'CREATE SCHEMA '):-1].decode('ascii'))
        # Only the four psql database references use format(%I) and gexec.
        match = re.fullmatch(rb"SELECT format\('([^']+)', current_database\(\)\) \\gexec", statement)
        if match:
            statement = match[1].replace(b'%I', b'"{{database}}"') + b';'
        steps.append((command_tag(statement), statement))
    if remaining or schemas != inventory['schemas'] or len(steps) != 150:
        raise Mismatch('fixture does not cover the v1 schema inventory')
    return steps


def compare(plan, expected):
    preamble, *steps = plan.split(STEP)
    if any(line and not line.startswith(b'-- ') for line in preamble.splitlines()):
        raise Mismatch('unexpected text before installer steps')
    line = preamble.count(b'\n') + 2
    for number, (tag, sql) in enumerate(expected, 1):
        label = f'installer step {number} ({tag.decode("ascii")}, line {line})'
        if number > len(steps):
            raise Mismatch(f'{label} missing')
        actual_tag, _, actual_sql = steps[number - 1].partition(b'\n')
        if tag != actual_tag:
            raise Mismatch(f'{label} command tag differs')
        if sql != actual_sql.rstrip(b'\n'):
            raise Mismatch(f'{label} statement differs')
        line += steps[number - 1].count(b'\n') + 1
    if len(steps) > len(expected):
        raise Mismatch(f'unexpected installer step {len(expected) + 1}')


def main():
    try:
        compare(read(PLAN), reviewed_steps())
    except Mismatch as error:
        print(f'M2 schema check failed: {error}', file=sys.stderr)
        return 1
    print('M2 v1 source matches: 5 schemas, 22 declarations, 150 installer steps.')
    print('No SQL executed. Native catalog qualification remains open.')
    return 0


if __name__ == '__main__':
    sys.exit(main())

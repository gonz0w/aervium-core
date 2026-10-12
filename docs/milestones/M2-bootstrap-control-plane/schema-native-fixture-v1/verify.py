#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Focused disposable native SQL/ACL qualification; never a startup validator."""
import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
from pathlib import Path

EXPECTED_SOURCE = '3dc3fc8cf89d01876cbb688bd6e4e9fc52238e06e62299fb03b54b23490090d8'
USERS = {'admin': ('postgres', 'postgres'),
         'runtime': ('aervium', 'aervium_runtime'),
         'migrator': ('aervium_migrate', 'aervium_migrator'),
         'wrong': ('aervium_wrong', 'aervium_runtime')}
PREFIX = "n.nspname LIKE 'aervium\\_%' ESCAPE '\\'"


def literal(value):
    return "'" + value.replace("'", "''") + "'"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ssh-config', required=True, type=Path)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.output.exists() or args.output.with_suffix('.observations.jsonl').exists():
        raise ValueError('refusing to overwrite an existing receipt')
    if (not args.ssh_config.is_absolute() or args.ssh_config.is_symlink()
            or args.ssh_config.stat().st_uid != os.getuid()
            or args.ssh_config.stat().st_mode & 0o077):
        raise ValueError('SSH configuration custody mismatch')
    config_lines = [shlex.split(line) for line in args.ssh_config.read_text().splitlines()]
    expected_keys = ['Host', 'HostName', 'User', 'Port', 'IdentityFile', 'IdentitiesOnly',
                     'IdentityAgent', 'StrictHostKeyChecking', 'UserKnownHostsFile',
                     'BatchMode', 'ConnectTimeout', 'LogLevel']
    if any(len(line) != 2 for line in config_lines) or [line[0] for line in config_lines] != expected_keys:
        raise ValueError('unexpected SSH directive or host block')
    config = dict(config_lines)
    fixed = {'Host': 'freebsd', 'HostName': '127.0.0.1', 'User': 'root',
             'IdentitiesOnly': 'yes', 'IdentityAgent': 'none',
             'StrictHostKeyChecking': 'accept-new', 'BatchMode': 'yes',
             'ConnectTimeout': '5', 'LogLevel': 'ERROR'}
    if any(config[key] != value for key, value in fixed.items()) or not 1024 <= int(config['Port']) <= 65535:
        raise ValueError('only disposable loopback SSH profile allowed')
    for key, basename in [('IdentityFile', 'lab.key'), ('UserKnownHostsFile', 'known_hosts')]:
        path = Path(config[key])
        if path != args.ssh_config.parent / basename or path.is_symlink() or not path.is_file():
            raise ValueError('unexpected disposable SSH file')
        if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
            raise ValueError('SSH file custody mismatch')
    source = args.inventory.read_bytes()
    if hashlib.sha256(source).hexdigest() != EXPECTED_SOURCE:
        raise ValueError('unreviewed source inventory')
    inventory = json.loads(source)
    observations = []

    def run(role, sql):
        user, dbrole = USERS[role]
        command = ['env', '-i', 'PATH=/usr/local/bin:/usr/bin:/bin',
                   'PGPASSFILE=/dev/null', 'psql', '-X', '-w', '-qAt',
                   '-v', 'ON_ERROR_STOP=1', '-v', 'VERBOSITY=verbose',
                   '-h', '/var/run/aervium-schema-fixture', '-p', '55434',
                   '-U', dbrole, 'aervium_fixture', '-c', sql]
        remote = shlex.join(['su', '-m', user, '-c', shlex.join(command)])
        result = subprocess.run(['ssh', '-F', str(args.ssh_config), 'freebsd', remote],
                                capture_output=True, timeout=30, check=False)
        # Never emit raw SQL, stderr or data-bearing server errors in receipts.
        codes = re.findall(rb'(?:ERROR|FATAL):\s+([A-Z0-9]{5}):', result.stderr)
        if b'Peer authentication failed for user \"aervium_runtime\"' in result.stderr:
            codes = [b'peer-authentication-failed']
        return result.returncode, result.stdout.decode(), codes

    def query(sql, role='admin'):
        code, out, states = run(role, sql)
        if code:
            raise ValueError('fixture query failed; SQLSTATE=' +
                             (states[-1].decode() if states else 'unclassified'))
        return out.strip()

    def record(name, passed, detail=None):
        observation = {'name': name, 'passed': bool(passed), **(detail or {})}
        observations.append(observation)
        with args.output.with_suffix('.observations.jsonl').open('a') as journal:
            journal.write(json.dumps(observation) + '\n')
        if not passed:
            raise ValueError('failed fixture observation: ' + name)

    def boolean(sql, role='admin'):
        return query(sql, role) == 't'

    def denied(name, role, sql, expected='42501'):
        code, out, states = run(role, sql)
        record(name, code != 0 and bool(states) and states[-1].decode() == expected,
               {('sqlstate' if len(expected) == 5 else 'client_error_category'): expected})

    record('server-version', query('SHOW server_version') == '18.6')
    record('effective-flush-settings', boolean("SELECT current_setting('fsync')='on' "
           "AND current_setting('full_page_writes')='on' AND current_setting('synchronous_commit')='on'"))
    record('private-socket-only', query('SHOW listen_addresses') == '')
    roles = ['aervium_runtime', 'aervium_migrator', 'aervium_storage_owner', 'aervium_bookkeeping_executor']
    role_list = ','.join(literal(r) for r in roles)
    record('restricted-role-attributes', boolean("SELECT count(*)=4 AND bool_and(NOT rolsuper "
           "AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls "
           "AND NOT rolinherit AND rolcanlogin=(rolname IN ('aervium_runtime','aervium_migrator'))) "
           f'FROM pg_roles WHERE rolname IN ({role_list})'))
    record('no-role-memberships', boolean('SELECT NOT EXISTS(SELECT 1 FROM pg_auth_members m '
           f'JOIN pg_roles r ON r.oid IN (m.roleid,m.member) WHERE r.rolname IN ({role_list}))'))
    record('login-passwords-absent', boolean("SELECT bool_and(rolpassword IS NULL) FROM pg_authid "
           "WHERE rolname IN ('aervium_runtime','aervium_migrator')"))
    for role in ('runtime', 'migrator'):
        record(role + '-actual-peer', query("SELECT current_user||':'||session_user", role) ==
               USERS[role][1] + ':' + USERS[role][1])
        record(role + '-database-rights', boolean("SELECT has_database_privilege(current_user, "
               "current_database(),'CONNECT') AND NOT has_database_privilege(current_user, "
               "current_database(),'CREATE') AND NOT has_database_privilege(current_user, "
               "current_database(),'TEMPORARY')", role))
        denied(role + '-owner-set-role-denied', role, 'SET ROLE aervium_storage_owner')
        denied(role + '-executor-set-role-denied', role, 'SET ROLE aervium_bookkeeping_executor')
        denied(role + '-ddl-denied', role, 'BEGIN; CREATE TABLE aervium_manifest.unexpected(id integer); ROLLBACK')
        denied(role + '-temp-denied', role, 'BEGIN; CREATE TEMP TABLE unexpected(id integer); ROLLBACK')
    denied('wrong-os-peer-denied', 'wrong', 'SELECT 1', 'peer-authentication-failed')

    table_objects = [o for o in inventory['objects'] if o['kind'] == 'table']
    actual = json.loads(query("SELECT json_agg(n.nspname||'.'||c.relname ORDER BY n.nspname,c.relname) "
                             f"FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {PREFIX} AND c.relkind='r'"))
    record('exact-table-names', actual == sorted(o['name'] for o in table_objects))
    record('table-owners-and-persistence', boolean('SELECT count(*)=18 AND bool_and('
           "pg_get_userbyid(c.relowner)='aervium_storage_owner' AND c.relpersistence='p' "
           'AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity AND NOT c.relispartition) '
           f"FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {PREFIX} AND c.relkind='r'"))
    record('exact-schema-owners', boolean("SELECT count(*)=5 AND bool_and("
           "pg_get_userbyid(n.nspowner)='aervium_storage_owner') FROM pg_namespace n WHERE " + PREFIX))
    record('no-unadmitted-relation-kinds', boolean('SELECT NOT EXISTS(SELECT 1 FROM pg_class c '
           f"JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {PREFIX} AND c.relkind NOT IN ('r','i'))"))
    record('no-default-generated-dropped-columns', boolean('SELECT NOT EXISTS(SELECT 1 FROM pg_attribute a '
           'JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace '
           f"WHERE {PREFIX} AND c.relkind='r' AND a.attnum>0 AND "
           "(a.attisdropped OR a.atthasdef OR a.attidentity<>'' OR a.attgenerated<>''))"))
    record('constraint-validity-and-actions', boolean('SELECT count(*)>0 AND bool_and('
           'k.convalidated AND k.conenforced AND NOT k.condeferrable AND NOT k.condeferred '
           "AND (k.contype<>'f' OR (k.confupdtype='a' AND k.confdeltype='a' AND k.confmatchtype='s'))) "
           'FROM pg_constraint k JOIN pg_namespace n ON n.oid=k.connamespace WHERE ' + PREFIX))
    record('indexes-valid-ready-live', boolean('SELECT count(*)>0 AND bool_and('
           'i.indisvalid AND i.indisready AND i.indislive) FROM pg_index i JOIN pg_class c '
           'ON c.oid=i.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE ' + PREFIX))
    record('exact-explicit-indexes', query('SELECT string_agg(c.relname,\',\' ORDER BY c.relname) '
           'FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace '
           f'WHERE {PREFIX} AND NOT EXISTS(SELECT 1 FROM pg_constraint k WHERE k.conindid=c.oid)') ==
           'live_principal_name,live_session_slot')
    record('no-user-trigger-or-rule', boolean('SELECT NOT EXISTS(SELECT 1 FROM pg_trigger t '
           'JOIN pg_class c ON c.oid=t.tgrelid JOIN pg_namespace n ON n.oid=c.relnamespace '
           f"WHERE {PREFIX} AND NOT t.tgisinternal) AND NOT EXISTS(SELECT 1 FROM pg_rewrite r "
           f'JOIN pg_class c ON c.oid=r.ev_class JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {PREFIX})'))
    record('stock-ri-triggers-enabled', boolean('SELECT count(*)>0 AND bool_and('
           "t.tgisinternal AND t.tgenabled='O' AND t.tgconstraint<>0 AND pn.nspname='pg_catalog' "
           "AND p.proname LIKE 'RI_FKey_%') FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid "
           'JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_proc p ON p.oid=t.tgfoid '
           'JOIN pg_namespace pn ON pn.oid=p.pronamespace WHERE ' + PREFIX))

    # ACL lookup functions include PUBLIC/inherited effects. Verify every relation
    # and column, including absence of whole-table UPDATE and grant options.
    columns = json.loads(query("SELECT json_agg(json_build_object('table',n.nspname||'.'||c.relname,"
           "'name',a.attname,'type',format_type(a.atttypid,a.atttypmod)) ORDER BY n.nspname,c.relname,a.attnum) "
           'FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace '
           f"WHERE {PREFIX} AND c.relkind='r' AND a.attnum>0 AND NOT a.attisdropped"))
    for c in columns:
        if not re.fullmatch(r'[a-z_][a-z0-9_]*', c['name']) or c['type'] not in ('bytea', 'smallint', 'integer', 'bigint', 'text', 'boolean'):
            raise ValueError('unreviewed fixture column identifier/type')
    for obj in table_objects:
        name = obj['name']
        if not re.fullmatch(r'aervium_[a-z]+\.[a-z_]+', name):
            raise ValueError('invalid fixture identifier')
        table_columns = [c for c in columns if c['table'] == name]
        for role in ('runtime', 'migrator'):
            grants = obj['login_privileges'][USERS[role][1]]
            terms = []
            for right in ('SELECT', 'INSERT', 'DELETE', 'UPDATE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'):
                expected = bool(grants.get(right.lower())) if right != 'UPDATE' else False
                terms.append("has_table_privilege(current_user," + literal(name) + ',' + literal(right) + ')=' + str(expected).lower())
                terms.append("NOT has_table_privilege(current_user," + literal(name) + ',' + literal(right + ' WITH GRANT OPTION') + ')')
            for c in table_columns:
                terms.append('has_column_privilege(current_user,' + literal(name) + ',' + literal(c['name']) + ",'UPDATE')=" + str(c['name'] in grants.get('update', [])).lower())
                terms.append('NOT has_column_privilege(current_user,' + literal(name) + ',' + literal(c['name']) + ",'UPDATE WITH GRANT OPTION')")
            record(role + '-exact-acl-' + name, boolean('SELECT ' + ' AND '.join(terms), role))
            # Real statements prove parser/permission enforcement, with zero rows
            # deliberately avoiding any claim of valid durable authority/crypto.
            statements = ['SELECT count(*) FROM ' + name]
            if grants.get('insert'):
                statements.append('INSERT INTO ' + name + ' SELECT ' + ','.join('NULL::' + c['type'] for c in table_columns) + ' WHERE false')
            if grants.get('delete'):
                statements.append('DELETE FROM ' + name + ' WHERE false')
            for col in grants.get('update', []):
                statements.append('UPDATE ' + name + ' SET ' + col + '=' + col + ' WHERE false')
            query('BEGIN; ' + '; '.join(statements) + '; ROLLBACK', role)
            record(role + '-positive-statements-' + name, True)
            denied(role + '-truncate-denied-' + name, role, 'BEGIN; TRUNCATE ONLY ' + name + '; ROLLBACK')

    record('executor-narrow-tables', boolean("SELECT bool_and("
           "has_table_privilege('aervium_bookkeeping_executor',c.oid,'SELECT')="
           "(c.relname IN ('encryption_attempt','decision_watermark') AND n.nspname='aervium_bookkeeping') "
           "AND NOT has_table_privilege('aervium_bookkeeping_executor',c.oid,'UPDATE') "
           "AND NOT has_table_privilege('aervium_bookkeeping_executor',c.oid,'INSERT') "
           "AND NOT has_table_privilege('aervium_bookkeeping_executor',c.oid,'DELETE')) "
           f"FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {PREFIX} AND c.relkind='r'"))
    record('executor-column-updates', boolean('SELECT bool_and('
           "has_column_privilege('aervium_bookkeeping_executor',c.oid,a.attnum,'UPDATE')="
           "(n.nspname='aervium_bookkeeping' AND ((c.relname='encryption_attempt' AND a.attname='attempts') OR "
           "(c.relname='decision_watermark' AND a.attname IN ('utc_seconds','nanoseconds'))))) "
           'FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace '
           f"WHERE {PREFIX} AND c.relkind='r' AND a.attnum>0"))
    record('executor-create-revoked', boolean("SELECT NOT has_schema_privilege('aervium_bookkeeping_executor','aervium_bookkeeping','CREATE')"))
    record('owner-database-create-revoked', boolean("SELECT NOT has_database_privilege('aervium_storage_owner',current_database(),'CREATE')"))
    record('function-attributes', boolean("SELECT count(*)=2 AND bool_and(p.prokind='f' "
           "AND pg_get_userbyid(p.proowner)='aervium_bookkeeping_executor' AND l.lanname='sql' "
           "AND p.prosecdef AND p.proisstrict AND p.provolatile='v' AND p.proparallel='u' "
           "AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND p.pronargdefaults=0) "
           'FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_language l ON l.oid=p.prolang WHERE ' + PREFIX))
    for obj in inventory['objects']:
        if obj['kind'] == 'function':
            for role in ('runtime', 'migrator'):
                record(role + '-function-execute-' + obj['name'], boolean('SELECT has_function_privilege(current_user,' + literal(obj['signature']) + ",'EXECUTE') AND NOT has_function_privilege(current_user," + literal(obj['signature']) + ",'EXECUTE WITH GRANT OPTION')", role))
    for obj in inventory['objects']:
        if obj['kind'] != 'function':
            continue
        source_doc = (args.inventory.parent / obj['source']).read_text()
        definition = re.search(r'CREATE FUNCTION\s+' + re.escape(obj['name']) + r'\(.*?\$body\$;', source_doc, re.S).group()
        if hashlib.sha256(definition.encode()).hexdigest() != obj['declaration_sha256']:
            raise ValueError('function source declaration mismatch')
        expected_body = definition.split('$body$')[1]
        actual_body = query("SELECT encode(convert_to(prosrc,'UTF8'),'hex') FROM pg_proc WHERE oid=" + literal(obj['signature']) + '::regprocedure')
        record('exact-function-body-' + obj['name'], bytes.fromhex(actual_body).decode() == expected_body)
    record('no-public-object-acls', boolean('SELECT NOT EXISTS(SELECT 1 FROM pg_class c '
           'JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL '
           f"aclexplode(COALESCE(c.relacl,acldefault('r',c.relowner))) x WHERE {PREFIX} AND x.grantee=0) "
           'AND NOT EXISTS(SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace '
           f"CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) x WHERE {PREFIX} AND x.grantee=0)"))
    record('no-public-type-acls', boolean('SELECT NOT EXISTS(SELECT 1 FROM pg_type t '
           'JOIN pg_namespace n ON n.oid=t.typnamespace CROSS JOIN LATERAL '
           f"aclexplode(COALESCE(t.typacl,acldefault('T',t.typowner))) x WHERE {PREFIX} AND t.typtype='c' AND x.grantee=0)"))
    record('row-array-type-effective-rights', boolean("SELECT count(*)=72 AND bool_and(NOT "
           "has_type_privilege(r.oid,t.oid,'USAGE')) FROM pg_type t JOIN pg_namespace n ON n.oid=t.typnamespace "
           "CROSS JOIN pg_roles r WHERE " + PREFIX +
           " AND r.rolname IN ('aervium_runtime','aervium_migrator') AND (t.typtype='c' OR (t.typcategory='A' AND t.typelem<>0))"))
    record('manifest-source-binding', boolean("SELECT count(*)=1 AND bool_and(singleton=1 AND "
           "encode(source_inventory_sha256,'hex')=" + literal(EXPECTED_SOURCE) + ') FROM aervium_manifest.installation'))
    # Synthetic bookkeeping metadata only: no key material or admitted private Seal.
    environment = "decode(repeat('01',16),'hex')"
    account = "convert_to('123456789012','UTF8')"
    key = "decode(repeat('02',16),'hex')"
    binding = ','.join((environment, account))
    reservation = binding + ',' + key
    query('BEGIN; INSERT INTO aervium_bookkeeping.account_anchor VALUES(1,' + binding +
          '); INSERT INTO aervium_bookkeeping.wrapping_key_lifetime VALUES(' + reservation +
          ',1); INSERT INTO aervium_bookkeeping.encryption_attempt VALUES(' + reservation +
          ',0); INSERT INTO aervium_bookkeeping.decision_watermark VALUES(' + binding +
          ',10,0); COMMIT', 'migrator')
    record('migrator-bookkeeping-seed', True)
    record('runtime-anchor-for-update', query('BEGIN; SELECT singleton FROM '
           'aervium_bookkeeping.account_anchor FOR UPDATE; ROLLBACK', 'runtime') == '1')
    record('runtime-reservation-ordinal', query('SELECT ordinal FROM '
           'aervium_bookkeeping.reserve_attempt(' + reservation + ')', 'runtime') == '1')
    record('reservation-confirmed-row', query('SELECT attempts FROM aervium_bookkeeping.encryption_attempt') == '1')
    record('reservation-missing-binding', query('SELECT count(*) FROM '
           'aervium_bookkeeping.reserve_attempt(' + binding + ",decode(repeat('03',16),'hex'))", 'runtime') == '0')
    record('reservation-strict-null', query('SELECT count(*) FROM '
           'aervium_bookkeeping.reserve_attempt(NULL,' + account + ',' + key + ')', 'runtime') == '0')
    record('time-advance', query("SELECT utc_seconds||':'||nanoseconds FROM "
           'aervium_bookkeeping.advance_time(' + binding + ',10,100)', 'runtime') == '10:100')
    record('time-equal-pair', query('SELECT count(*) FROM aervium_bookkeeping.advance_time(' +
           binding + ',10,100)', 'migrator') == '1')
    record('time-regression-rejected', query('SELECT count(*) FROM aervium_bookkeeping.advance_time(' +
           binding + ',9,999999999)', 'runtime') == '0')
    record('time-invalid-pair-rejected', query('SELECT count(*) FROM aervium_bookkeeping.advance_time(' +
           binding + ',10,1000000000)', 'runtime') == '0')
    for role in ('runtime', 'migrator'):
        denied(role + '-direct-counter-update-denied', role,
               'BEGIN; UPDATE aervium_bookkeeping.encryption_attempt SET attempts=0; ROLLBACK')
        denied(role + '-direct-watermark-update-denied', role,
               'BEGIN; UPDATE aervium_bookkeeping.decision_watermark SET utc_seconds=0; ROLLBACK')
        denied(role + '-wrapping-history-delete-denied', role,
               'BEGIN; DELETE FROM aervium_bookkeeping.wrapping_key_lifetime WHERE false; ROLLBACK')
        denied(role + '-manifest-update-denied', role,
               'BEGIN; UPDATE aervium_manifest.installation SET schema_contract=1; ROLLBACK')
    # DBA fault setup is explicitly separate from all application privileges.
    query('UPDATE aervium_bookkeeping.encryption_attempt SET attempts=16777216')
    record('reservation-cap-rejected', query('SELECT count(*) FROM '
           'aervium_bookkeeping.reserve_attempt(' + reservation + ')', 'runtime') == '0')
    record('reservation-cap-retained', query('SELECT attempts FROM aervium_bookkeeping.encryption_attempt') == '16777216')
    # Keep a symbolic observation dump as evidence only, not an admitted baseline.
    snapshot = query("SELECT json_build_object('columns',(SELECT json_agg(row_to_json(v) ORDER BY v.table_name,v.attnum) FROM "
           "(SELECT n.nspname||'.'||c.relname AS table_name,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod) AS type,"
           "a.attnotnull,COALESCE(co.collname,'') AS collation FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid "
           'JOIN pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_collation co ON co.oid=a.attcollation '
           f"WHERE {PREFIX} AND c.relkind='r' AND a.attnum>0) v),'constraints',(SELECT json_agg(row_to_json(v) "
           "ORDER BY v.table_name,v.conname) FROM (SELECT n.nspname||'.'||c.relname AS table_name,k.conname,k.contype,"
           "pg_get_constraintdef(k.oid,false) AS definition FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid "
           f'JOIN pg_namespace n ON n.oid=c.relnamespace WHERE {PREFIX}) v))')
    canonical = (json.dumps(json.loads(snapshot), sort_keys=True, separators=(',', ':')) + '\n').encode()
    args.output.with_suffix('.catalog.json').write_bytes(canonical)
    receipt = {'kind': 'disposable-native-schema-permission-fixture', 'source_inventory_sha256': EXPECTED_SOURCE,
               'catalog_observation_sha256': hashlib.sha256(canonical).hexdigest(),
               'catalog_is_runtime_baseline': False, 'max_concurrent_fixture_database_connections': 1,
               'observations': observations, 'count': len(observations),
               'limitations': ['zero-row DML probes prove permissions only, not valid durable data/crypto',
                               'no complete M01-M16 or B/I/A/E/R/T qualification',
                               'no product installer/startup admission or public/runtime evidence']}
    args.output.write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({'passed': len(observations), 'receipt': str(args.output)}))


if __name__ == '__main__':
    main()

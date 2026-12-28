#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fixed LC03–05 same-live-lease collection stage. Refs gonz0w/aervium-core#316.

Called only by catalog-builder inside its existing custody, never a standalone
launcher or a live-guest handoff. No effect occurs on import. Current independent
entry/FD expectation is absent: load refuses BEFORE VM/key acquisition.
"""
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import tarfile
import time
from collections import namedtuple

ROOT = Path(__file__).resolve().parents[1]
ENTRIES = 'docs/testing/M2-full-catalog-entries-source-build-2026-12-27-refusal.json'
WORKER = 'docs/testing/M2-full-catalog-qualifier-worker-source-build-2026-12-27-refusal.json'
SQL = 'docs/milestones/M2-bootstrap-control-plane/schema-native-fixture-v1/install.psql'
DEPS = 'docs/milestones/M2-bootstrap-control-plane/dependency-native-receipt-2026-10-10.json'
PGDATA = '/var/db/aervium-schema-fixture'
SOCKET = '/var/run/aervium-schema-fixture'
SHARE = '/usr/local/share/aervium-schema-full'
TOOLS = ('controller', 'owner', 'observer', 'worker')
PATHS = tuple('/usr/local/libexec/aervium-schema-full-' + n + '-v1' for n in TOOLS)
ARTIFACTS = tuple('catalog-full-' + n + '-freebsd-amd64' for n in TOOLS)
OUTPUT_CAP = 8 << 20  # Original BU combined stdout/stderr bound, NOT enlarged.
FAMILIES = frozenset(('schemas_database', 'relations', 'columns', 'constraints',
                     'indexes', 'functions', 'types_collations',
                     'triggers_dependencies_denials', 'roles_membership',
                     'acl_defaults_effective_rights'))
# Independently reviewed native entry/FD/SSH-chain evidence must be adopted in
# source, including the exact candidate/source inventory. Caller files and fresh
# observations cannot fill this. Historical role/FD receipts are NOT accepted.
_ACCEPTED_ENTRY = None
_Pin = namedtuple('_Pin', 'profile sources artifacts bundle sql directory')


def _hash(b):
    return hashlib.sha256(b).hexdigest()


def _wire(v):
    return (json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=False,
                       allow_nan=False) + '\n').encode('utf-8')


def _object(raw, cap, *, receipt=False):
    if not isinstance(raw, bytes) or len(raw) > cap:
        raise ValueError('collection document bound')
    # Bound before decoder recursion/allocation; string contents are not tokens.
    depth = nodes = string = 0
    quoted = escaped = False
    for b in raw:
        if quoted:
            string += 1
            if string > 131072:
                raise ValueError('collection string bound')
            if escaped:
                escaped = False
            elif b == 92:
                escaped = True
            elif b == 34:
                quoted = False
        elif b == 34:
            quoted, string = True, 0
        elif b in (91, 123):
            depth += 1; nodes += 1
            if depth > 12 or nodes > 524288:
                raise ValueError('collection structure bound')
        elif b in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError('collection structure mismatch')
    if depth or quoted:
        raise ValueError('collection truncated document')
    def pairs(rows):
        result = {}
        for k, v in rows:
            if k in result:
                raise ValueError('collection duplicate key')
            result[k] = v
        return result
    def constant(_):
        raise ValueError('collection invalid numeric constant')
    def integer(s):
        n = int(s)
        if not -(1 << 63) <= n < 1 << 63:
            raise ValueError('collection integer bound')
        return n
    def floating(s):
        # Historical dependency receipt timings are signed source metadata,
        # never catalog values or native authority. Catalog wire stays integer.
        n = float(s)
        if not receipt or not math.isfinite(n):
            raise ValueError('collection floating value refused')
        return n
    result = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant,
                        parse_int=integer, parse_float=floating)
    if not isinstance(result, dict):
        raise ValueError('collection object required')
    return result


def _file(path, cap):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= cap:
        raise ValueError('collection fixed file refused')
    return path.read_bytes()


_ENTRY_PATHS = {
    'launch_env': '/usr/bin/env',
    'sshd': '/usr/sbin/sshd',
    'sshd_session': '/usr/libexec/sshd-session',
    'sshd_auth': '/usr/libexec/sshd-auth',
    'login_shell': '/bin/sh',
    'entry_loader': '/libexec/ld-elf.so.1',
}


def _profile():
    p = _ACCEPTED_ENTRY
    if p is None:
        raise ValueError('independent full entry/FD profile not admitted')
    keys = {'entry_build_receipt_sha256', 'worker_build_receipt_sha256',
            'native_profile_sha256', 'packet_profile_sha256',
            'observer_budget_sha256', 'dependency_receipt_sha256',
            'notices_sha256'}
    if (not isinstance(p, dict) or set(p) != keys | set(_ENTRY_PATHS)
            or any(not isinstance(p[k], str) or not re.fullmatch('[0-9a-f]{64}', p[k]) for k in keys)):
        raise ValueError('independent collection profile refused')
    for key, path in _ENTRY_PATHS.items():
        row = p[key]
        if (not isinstance(row, dict) or set(row) != {'path', 'bytes', 'sha256', 'source_receipt_sha256'}
                or row['path'] != path or type(row['bytes']) is not int or not 0 < row['bytes'] <= 33554432
                or any(not isinstance(row[k], str) or not re.fullmatch('[0-9a-f]{64}', row[k])
                       for k in ('sha256', 'source_receipt_sha256'))):
            raise ValueError('independent fixed entry chain refused')
    return p


def _source_hash(name):
    path = ROOT / name
    if name != 'internal/databaseworker/testdata/catalog-invented-public.json':
        return _hash(_file(path, 4 << 20))

    # The full entry tests copy one larger public fixture. Pin it independently
    # of the build record and keep both catalog wire and other file caps intact.
    size = 4_260_865
    expected = '27dcce8f3a42f35d270d8d94e15c7c2abc1e3660ca89be54bf5f53f775eed11a'
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        raise ValueError('collection public fixture size or path refused')
    with path.open('rb') as stream:
        digest = hashlib.sha256()
        remaining = size
        while remaining:
            chunk = stream.read(min(remaining, 65536))
            if not chunk:
                raise ValueError('collection public fixture truncated')
            digest.update(chunk)
            remaining -= len(chunk)
        if stream.read(1) or digest.hexdigest() != expected:
            raise ValueError('collection public fixture changed')
    return expected


def _source_rows(doc):
    rows = doc['sources']
    if not isinstance(rows, list) or not 1 <= len(rows) <= 512:
        raise ValueError('collection source inventory bound')
    result = {}
    for r in rows:
        name = r['path']
        if (set(r) != {'path', 'sha256'} or not isinstance(name, str)
                or Path(name).is_absolute() or '..' in Path(name).parts or name in result
                or not re.fullmatch('[0-9a-f]{64}', r['sha256'])
                or _source_hash(name) != r['sha256']):
            raise ValueError('collection source inventory mismatch')
        result[name] = r['sha256']
    return result


def _check_build_profile(entries, worker):
    target = {'GOOS': 'freebsd', 'GOARCH': 'amd64', 'GOAMD64': 'v1', 'CGO_ENABLED': '0'}
    if (entries['format'] != 'aervium-full-catalog-entry-source-build'
            or worker['format'] != 'aervium-catalog-full-worker-source-build'
            or entries['version'] != 1 or worker['version'] != 1 or worker['profile'] != 2
            or entries['go'] != '1.27.5' or worker['go'] != entries['go']
            or entries['target'] != target or worker['target'] != target):
        raise ValueError('collection fixed build profile refused')


def _reviewed_dependencies(profile):
    raw = _file(ROOT / DEPS, 4 << 20)
    digest = _hash(raw)
    if digest != profile['dependency_receipt_sha256']:
        raise ValueError('collection reviewed dependency receipt changed')
    return raw


def load(artifacts_dir, custody, signers):
    profile = _profile()  # MUST precede even filesystem/git/VM/key effects.
    dependency_sha = _hash(_reviewed_dependencies(profile))
    directory = Path(artifacts_dir)
    entry_raw, worker_raw = _file(ROOT / ENTRIES, 4 << 20), _file(ROOT / WORKER, 4 << 20)
    entries, worker = _object(entry_raw, 4 << 20), _object(worker_raw, 4 << 20)
    if (_hash(entry_raw) != profile['entry_build_receipt_sha256']
            or _hash(worker_raw) != profile['worker_build_receipt_sha256']):
        raise ValueError('collection independently qualified build mismatch')
    _check_build_profile(entries, worker)
    sources = _source_rows(entries)
    for name, sha in _source_rows(worker).items():
        if name in sources and sources[name] != sha:
            raise ValueError('collection shared source mismatch')
        sources[name] = sha
    sources.update({ENTRIES: _hash(entry_raw), WORKER: _hash(worker_raw), DEPS: dependency_sha})
    for name in (SQL, 'tools/catalog-collection.py',
                 'tools/catalog-builder.py', 'tools/catalog-campaign.py'):
        sources[name] = _hash(_file(ROOT / name, 4 << 20))
    binaries, tools = [], {}
    if [r['entry'] for r in entries['entries']] != list(TOOLS[:3]):
        raise ValueError('collection entry inventory refused')
    records = entries['entries'] + [{'sha256': worker['binary_sha256'], 'bytes': worker['binary_bytes']}]
    for i, r in enumerate(records):
        raw = _file(directory / ARTIFACTS[i], 33554432)
        if len(raw) != r['bytes'] or _hash(raw) != r['sha256']:
            raise ValueError('collection artifact mismatch')
        binaries.append(raw)
        tools[TOOLS[i]] = {'path': PATHS[i], 'bytes': len(raw), 'sha256': _hash(raw),
                           'source_receipt_sha256': _hash(worker_raw if i == 3 else entry_raw)}
    tools['launch_env'] = dict(profile['launch_env'])
    inventory = _hash(_wire(sources))
    # The current signed host candidate is read from Git, never embedded into
    # its own inventoried source (which would require a self-hash fixed point).
    _, head_raw, _ = custody.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'])
    head = head_raw.decode('ascii').strip()
    if not re.fullmatch('[0-9a-f]{40}', head):
        raise ValueError('collection signed candidate grammar')
    bundle = _wire(dict(format='aervium-catalog-full-launch', version=1,
                        candidate=head, go=entries['go'], target='freebsd/amd64',
                        tools=tools, source_inventory_sha256=inventory,
                        **{k: profile[k] for k in ('packet_profile_sha256', 'observer_budget_sha256',
                                                   'dependency_receipt_sha256', 'notices_sha256')}))
    if len(bundle) > 16384:
        raise ValueError('collection bundle bound')
    custody.run(['git', '-c', 'gpg.ssh.allowedSignersFile=' + str(signers), '-C', str(ROOT),
                 'verify-commit', head])
    _, archive, _ = custody.run(['git', '-C', str(ROOT), 'archive', '--format=tar', head, *sorted(sources)])
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            if member.isdir():
                continue
            if not member.isfile() or member.name not in sources or member.name in seen:
                raise ValueError('collection signed source shape refused')
            if _hash(tar.extractfile(member).read()) != sources[member.name]:
                raise ValueError('collection signed source mismatch')
            seen.add(member.name)
    if seen != set(sources):
        raise ValueError('collection signed source missing')
    return _Pin(profile, tuple(sorted(sources.items())), tuple(binaries), bundle,
                _file(ROOT / SQL, 131072), directory)


def source_inventory(pin):
    if not isinstance(pin, _Pin) or pin.profile is not _profile():
        raise ValueError('collection original pin refused')
    return dict(pin.sources)


def validate(pin, artifacts_dir):
    if not isinstance(pin, _Pin) or pin.profile is not _profile() or Path(artifacts_dir) != pin.directory:
        raise ValueError('collection original pin refused')
    for name, sha in pin.sources:
        if _source_hash(name) != sha:
            raise ValueError('collection source changed')
    for name, raw in zip(ARTIFACTS, pin.artifacts):
        if _file(pin.directory / name, 33554432) != raw:
            raise ValueError('collection artifact changed')


def _lease(guest, lease):
    if (not isinstance(lease, dict) or set(lease) != {'process', 'config', 'port', 'setup_key', 'preparation'}
            or lease['config'] is not guest.config or type(lease['port']) is not int
            or not 1024 <= lease['port'] <= 65535 or not isinstance(lease['preparation'], dict)
            or lease['setup_key'] != guest.custody.work / 'rotated.key'
            or not any(p is lease['process'] for p in guest.custody.children)
            or lease['process'].poll() is not None or guest.custody.terminal
            or time.monotonic() >= guest.custody.deadline):
        raise ValueError('collection original live lease refused')


def _command(guest, script, data=None, seconds=120):
    code, out, err = guest.command(script, data=data, seconds=seconds)
    if code != 0 or err:
        raise ValueError('fixed collection setup refused')
    return out


# Public text only. This can disprove the proposed login chain, never
# establish what the SSH session actually executed. Leave stdin for SQL/key.
PUBLIC_LOGIN = r'''test ! -L /etc/passwd
test -f /etc/passwd
login_meta=$(stat -f '%u:%g:%Lp:%l' /etc/passwd)
test "$login_meta" = '0:0:644:1'
login_size=$(stat -f '%z' /etc/passwd)
test "$login_size" -gt 0
test "$login_size" -le 1048576
LC_ALL=C /usr/bin/awk -F: '
$1 == "root" {
  count++
  if (NF != 7 || $2 != "*" || $3 !~ /^0$/ || $4 !~ /^0$/ ||
      $6 != "/root" || $7 != "/bin/sh") bad=1
}
END { exit (bad || count != 1) }' /etc/passwd
'''


# This is EXPLICIT disposable setup, never product install or controller DDL.
# The shell retains the original foreground child ($!), stops and waits it in
# this SAME invocation, including failure traps. No PID file becomes authority.
SETUP = r'''set -eu
umask 077
''' + PUBLIC_LOGIN + r'''test "$(id -u root)" -eq 0
test "$(id -g root)" -eq 0
pw usermod root -G ''
test ! -e /var/db/aervium-schema-fixture
test ! -e /var/run/aervium-schema-fixture
test ! -e /var/run/aervium-schema-full
test ! -e /usr/local/share/aervium-schema-full
pw groupadd aerviumctl
pw groupadd aerviumdb
pw groupadd aervium
pw groupadd aervium_migrate
pw useradd aervium -g aervium -G aerviumctl,aerviumdb -w no -d /nonexistent -s /usr/sbin/nologin
pw useradd aervium_migrate -g aervium_migrate -G aerviumctl,aerviumdb -w no -d /nonexistent -s /usr/sbin/nologin
pw usermod postgres -G aerviumdb
printf 'passwd: files\ngroup: files\nhosts: files dns\nservices: files\nprotocols: files\nnetworks: files\nshells: files\nrpc: files\n' > /etc/nsswitch.conf
chmod 0644 /etc/nsswitch.conf
chmod 0555 /usr/bin/getent
''' + PUBLIC_LOGIN + r'''install -d -o postgres -g postgres -m 0700 /var/db/aervium-schema-fixture
install -d -o postgres -g aerviumdb -m 0750 /var/run/aervium-schema-fixture
install -d -o root -g wheel -m 0755 /var/run/aervium-schema-full /usr/local/share/aervium-schema-full
chroot -u postgres -g postgres -G postgres,aerviumdb / /usr/bin/env -i -C / PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C /usr/local/bin/initdb -D /var/db/aervium-schema-fixture --encoding=UTF8 --locale=C --auth-local=reject --auth-host=reject
cat > /var/db/aervium-schema-fixture/postgresql.conf <<'CONFIG'
listen_addresses = ''
port = 55434
unix_socket_directories = '/var/run/aervium-schema-fixture'
unix_socket_group = 'aerviumdb'
unix_socket_permissions = 0770
ssl = off
timezone = 'UTC'
datestyle = 'ISO, MDY'
CONFIG
cat > /var/db/aervium-schema-fixture/pg_hba.conf <<'HBA'
local all all peer map=aervium
host all all 0.0.0.0/0 reject
host all all ::0/0 reject
HBA
cat > /var/db/aervium-schema-fixture/pg_ident.conf <<'IDENT'
aervium postgres postgres
aervium aervium aervium_runtime
aervium aervium_migrate aervium_migrator
IDENT
chown postgres:postgres /var/db/aervium-schema-fixture/postgresql.conf /var/db/aervium-schema-fixture/pg_hba.conf /var/db/aervium-schema-fixture/pg_ident.conf
chmod 0600 /var/db/aervium-schema-fixture/postgresql.conf /var/db/aervium-schema-fixture/pg_hba.conf /var/db/aervium-schema-fixture/pg_ident.conf
cat > /usr/local/share/aervium-schema-full/install.psql
chown postgres:postgres /usr/local/share/aervium-schema-full/install.psql
chmod 0400 /usr/local/share/aervium-schema-full/install.psql
chroot -u postgres -g postgres -G postgres,aerviumdb / /usr/bin/env -i -C / PATH=/usr/local/bin:/usr/bin:/bin LANG=C LC_ALL=C /usr/local/bin/postgres -D /var/db/aervium-schema-fixture </dev/null >/var/tmp/aervium-catalog-preparation/setup-pg.stdout 2>/var/tmp/aervium-catalog-preparation/setup-pg.stderr &
server=$!
stopped=0
stop() { test "$stopped" -eq 0; stopped=1; kill -INT "$server"; wait "$server"; }
abort() { trap - EXIT HUP INT TERM; stop; exit 1; }
trap 'abort' EXIT HUP INT TERM
i=0
while test ! -S /var/run/aervium-schema-fixture/.s.PGSQL.55434; do
  kill -0 "$server"
  i=$((i+1)); test "$i" -le 100; sleep 0.01
done
chroot -u postgres -g postgres -G postgres,aerviumdb / /usr/bin/env -i -C / PATH=/usr/local/bin:/usr/bin:/bin PGPASSFILE=/dev/null LANG=C LC_ALL=C /usr/local/bin/psql -X -w -q -v ON_ERROR_STOP=1 -h /var/run/aervium-schema-fixture -p 55434 -U postgres postgres -c 'CREATE DATABASE aervium_fixture OWNER postgres'
chroot -u postgres -g postgres -G postgres,aerviumdb / /usr/bin/env -i -C / PATH=/usr/local/bin:/usr/bin:/bin PGPASSFILE=/dev/null LANG=C LC_ALL=C /usr/local/bin/psql -X -w -q -v ON_ERROR_STOP=1 -h /var/run/aervium-schema-fixture -p 55434 -U postgres aervium_fixture -f /usr/local/share/aervium-schema-full/install.psql
trap - EXIT HUP INT TERM
stop
rm /usr/local/share/aervium-schema-full/install.psql
test ! -e /var/db/aervium-schema-fixture/postmaster.pid
test ! -e /var/run/aervium-schema-fixture/.s.PGSQL.55434
test ! -e /var/run/aervium-schema-fixture/.s.PGSQL.55434.lock
'''


def _stage(guest, path, raw, mode):
    # path/mode from fixed source enumerations only; no response selects commands.
    script = 'set -eu\nset -C\numask 077\ntest ! -e ' + path + '\ntest ! -L ' + path + '\ncat > ' + path + '\nchmod ' + mode + ' ' + path
    _command(guest, script, raw)
    if _command(guest, 'sha256 -q ' + path) != (_hash(raw) + '\n').encode():
        raise ValueError('collection staged bytes mismatch')


def _seed(guest, pin, preparation):
    names = ('root', 'aervium', 'aervium_migrate', 'postgres')
    ids = {}
    for key, name in zip(('controller', 'runtime', 'migrator', 'postgres'), names):
        raw = _command(guest, 'set -eu\nid -u ' + name + '\nid -g ' + name + '\nid -G ' + name)
        rows = raw.decode('ascii').splitlines()
        if len(rows) != 3 or any(not re.fullmatch('[0-9]+(?: [0-9]+)*', r) for r in rows):
            raise ValueError('collection identity grammar')
        uid, gid, groups = int(rows[0]), int(rows[1]), sorted(map(int, rows[2].split()))
        if any(n < 0 or n > 2147483647 for n in (uid, gid, *groups)) or len(groups) != len(set(groups)):
            raise ValueError('collection identity range')
        ids[key] = dict(name=name, uid=uid, gid=gid, groups=groups)
    groups = {}
    for key, name in (('operator', 'aerviumctl'), ('socket', 'aerviumdb')):
        row = _command(guest, 'getent group ' + name).decode('ascii').strip().split(':')
        if len(row) != 4 or row[0] != name or not re.fullmatch('[1-9][0-9]*', row[2]):
            raise ValueError('collection group grammar')
        groups[key] = int(row[2])
    if ids['controller'] != dict(name='root', uid=0, gid=0, groups=[0]) or not 0 < groups['operator'] <= 2147483647 or not 0 < groups['socket'] <= 2147483647 or groups['operator'] == groups['socket']:
        raise ValueError('collection root/group profile')
    for key in ('runtime', 'migrator', 'postgres'):
        a = ids[key]
        expected = sorted([a['gid'], groups['socket']] + ([] if key == 'postgres' else [groups['operator']]))
        if not a['uid'] or not a['gid'] or a['groups'] != expected or len(set(expected)) != len(expected):
            raise ValueError('collection peer group profile')
    if len({ids[k]['uid'] for k in ids}) != 4 or len({ids[k]['gid'] for k in ids}) != 4:
        raise ValueError('collection identity aliases')
    files = {}
    paths = (('hba', PGDATA+'/pg_hba.conf'), ('ident', PGDATA+'/pg_ident.conf'),
             ('postgres_config', PGDATA+'/postgresql.conf'), ('pgdata', PGDATA),
             ('passwd', '/etc/passwd'), ('group', '/etc/group'), ('nsswitch', '/etc/nsswitch.conf'),
             ('pwd_db', '/etc/pwd.db'), ('getent', '/usr/bin/getent'))
    for key, path in paths:
        # pwd.db is stat metadata ONLY; no contents/hash/parse/copy operation.
        script = "stat -f '%d %i %u %g %Lp %Df %z %l' " + path
        raw = _command(guest, script).decode('ascii').strip().split()
        if len(raw) != 8 or any(not re.fullmatch('[0-9]+', v) for v in raw):
            raise ValueError('collection source metadata grammar')
        dev, ino, uid, gid, mode, flags, size, links = [int(v, 8 if i == 4 else 10) for i, v in enumerate(raw)]
        pg = key in ('hba', 'ident', 'postgres_config', 'pgdata')
        expected_mode = 0o700 if key == 'pgdata' else 0o600 if pg else 0o555 if key == 'getent' else 0o644
        if (not 0 <= dev <= 9223372036854775807 or not 0 < ino <= 9223372036854775807
                or flags or mode != expected_mode or uid != (ids['postgres']['uid'] if pg else 0)
                or gid != (ids['postgres']['gid'] if pg else 0)):
            raise ValueError('collection source profile')
        row = dict(path=path, kind='directory' if key == 'pgdata' else 'metadata' if key == 'pwd_db' else 'content',
                   device=dev, inode=ino, uid=uid, gid=gid, mode=mode, flags=flags)
        if key != 'pgdata':
            cap = 65536 if pg else 8388608 if key in ('pwd_db', 'getent') else 1048576
            if not 0 < size <= cap or links != 1:
                raise ValueError('collection source bound')
            row.update(bytes=size, links=links)
            if key != 'pwd_db':
                sha = _command(guest, 'sha256 -q ' + path).decode('ascii').strip()
                if not re.fullmatch('[0-9a-f]{64}', sha):
                    raise ValueError('collection source digest grammar')
                row['sha256'] = sha
        files[key] = row
    bundle = _object(pin.bundle, 16384)
    seed = dict(format='aervium-catalog-seed', version=1, launch_manifest_sha256=_hash(pin.bundle),
                preparation_receipt_sha256=_hash(_wire(preparation)), source_inventory_sha256=bundle['source_inventory_sha256'],
                native_profile_sha256=pin.profile['native_profile_sha256'], identities=ids, groups=groups, files=files,
                database=dict(name='aervium_fixture', port=55434, socket_path=SOCKET+'/.s.PGSQL.55434', pgdata=PGDATA))
    raw = _wire(seed)
    if len(raw) > 16384:
        raise ValueError('collection seed bound')
    return raw


def _collection_key(guest):
    c = guest.custody
    key = c.work / 'collection.key'
    c.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], seconds=30)
    public = _file(c.work / 'collection.key.pub', 1024)
    if not re.fullmatch(rb'ssh-ed25519 [A-Za-z0-9+/]{64,128}={0,2}(?: [^\r\n]{1,128})?\n', public):
        raise ValueError('collection public key grammar')
    return key, public.split(b' ', 2)[0] + b' ' + public.split(b' ', 2)[1].strip() + b'\n'


def _postsetup(guest, pin, seed):
    raw = _reviewed_dependencies(pin.profile)
    dependencies = _object(raw, 4 << 20, receipt=True)
    expected = {}
    executables = dependencies['executable_hashes']
    if {r['name'] for r in executables} != {'postgres', 'psql', 'pg_dump', 'pg_restore', 'initdb', 'pg_ctl'} or len(executables) != 6:
        raise ValueError('collection dependency executable inventory')
    for r in executables:
        expected['/usr/local/bin/' + r['name']] = (r['sha256'], r['bytes'])
    for r in dependencies['linked_library_hashes']:
        path = r['path']
        if not isinstance(path, str) or not re.fullmatch(r'/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+', path) or path in expected:
            raise ValueError('collection fixed library path')
        expected[path] = (r['sha256'], r['bytes'])
    if len(expected) != 25:
        raise ValueError('collection reviewed dependency inventory')
    expected.update({path: (_hash(data), len(data)) for path, data in zip(PATHS, pin.artifacts)})
    for key, path in _ENTRY_PATHS.items():
        expected[path] = (pin.profile[key]['sha256'], pin.profile[key]['bytes'])
    expected.update({SHARE+'/launch-v1.json': (_hash(pin.bundle), len(pin.bundle)), SHARE+'/seed-v1.json': (_hash(seed), len(seed))})
    paths = sorted(expected)
    if any(not re.fullmatch('[0-9a-f]{64}', expected[p][0]) or type(expected[p][1]) is not int or not 0 < expected[p][1] <= 33554432 for p in paths):
        raise ValueError('collection expected dependency digest grammar')
    # Commands derive only from the signed/admitted fixed receipt, never a
    # response-selected file or an observed hash promoted into an expectation.
    result = _command(guest, 'set -eu\n'+'\n'.join('sha256 -q '+p+'\nstat -f %z '+p for p in paths)).decode('ascii').splitlines()
    if result != [v for p in paths for v in (expected[p][0], str(expected[p][1]))]:
        raise ValueError('collection postsetup source substitution')


def _restrict(guest, public):
    forced = '/usr/bin/env -i -C / PATH=/usr/bin:/bin LANG=C LC_ALL=C ' + PATHS[0]
    entry = ('restrict,command="' + forced + '" ').encode() + public
    # Replace all setup/alternate authentication in this disposable root fixture.
    script = '''set -eu
umask 077
''' + PUBLIC_LOGIN + r'''test -d /root/.ssh; test ! -L /root/.ssh
: > /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys
cat > /etc/ssh/sshd_config <<'SSHD'
Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
UsePAM no
PermitRootLogin forced-commands-only
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
TrustedUserCAKeys none
AuthorizedKeysCommand none
AuthorizedKeysFile .ssh/authorized_keys
PermitUserEnvironment no
PermitUserRC no
AllowAgentForwarding no
AllowTcpForwarding no
AllowStreamLocalForwarding no
X11Forwarding no
PermitTunnel no
PermitTTY no
AllowUsers root
Subsystem sftp internal-sftp
SSHD
/usr/sbin/sshd -t
effective=$(/usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1)
printf '%s\n' "$effective" | /usr/bin/awk '
BEGIN {
  required["sshdsessionpath"]="/usr/libexec/sshd-session";
  required["sshdauthpath"]="/usr/libexec/sshd-auth";
  required["chrootdirectory"]="none";
  required["forcecommand"]="none";
  required["authenticationmethods"]="publickey";
  required["permitrootlogin"]="forced-commands-only";
  required["pubkeyauthentication"]="yes";
  required["authorizedkeysfile"]=".ssh/authorized_keys";
  required["authorizedkeyscommand"]="none";
  required["trustedusercakeys"]="none";
  required["passwordauthentication"]="no";
  required["kbdinteractiveauthentication"]="no";
  required["hostbasedauthentication"]="no";
  required["permituserenvironment"]="no";
  required["permituserrc"]="no";
  required["allowagentforwarding"]="no";
  required["allowtcpforwarding"]="no";
  required["allowstreamlocalforwarding"]="no";
  required["x11forwarding"]="no";
  required["permittunnel"]="no";
  required["permittty"]="no";
  required["allowusers"]="root";
  required["usepam"]="no";
}
{ key=$1; $1=""; sub(/^ /, "");
  if (key in required) { if (seen[key]++ || $0 != required[key]) bad=1; }
  if (key == "acceptenv" || key == "setenv") bad=1;
}
END { for (key in required) if (seen[key] != 1) bad=1; exit bad; }'
# The sole effective authorized key source is empty, all alternate auth is
# disabled and its validation has joined BEFORE the new collection entry.
test ! -s /root/.ssh/authorized_keys
cat > /root/.ssh/authorized_keys
/usr/sbin/service sshd reload
'''
    _command(guest, script, entry)


def _collection_config(guest, lease, key):
    work = guest.custody.work
    original_known = work / 'known_hosts'
    # This is the original BU02 instance record, not ssh-keyscan/accept-new.
    known_raw = _file(original_known, 65536)
    if original_known.stat().st_uid != os.getuid() or original_known.stat().st_mode & 0o077:
        raise ValueError('collection original host key custody')
    known = work / 'collection_known_hosts'
    with known.open('xb') as stream:
        stream.write(known_raw)
    known.chmod(0o600)
    config = work / 'collection_ssh_config'
    quote = lambda p: '"' + str(p).replace('\\', '\\\\').replace('"', '\\"') + '"'
    raw = ('Host freebsd\n HostName 127.0.0.1\n User root\n Port ' + str(lease['port'])
           + '\n IdentityFile ' + quote(key) + '\n IdentitiesOnly yes\n IdentityAgent none'
           + '\n StrictHostKeyChecking yes\n UserKnownHostsFile ' + quote(known)
           + '\n GlobalKnownHostsFile /dev/null\n BatchMode yes\n ConnectTimeout 5\n LogLevel ERROR'
           + '\n RequestTTY no\n ClearAllForwardings yes\n ForwardAgent no\n ForwardX11 no'
           + '\n PermitLocalCommand no\n ProxyCommand none\n CanonicalizeHostname no\n').encode()
    with config.open('xb') as stream:
        stream.write(raw)
    config.chmod(0o600)
    return config, known, known_raw


def _candidates(raw):
    if not isinstance(raw, bytes) or not raw.endswith(b'\n') or len(raw) > OUTPUT_CAP or raw.count(b'\n') != 2:
        raise ValueError('collection candidate stream bound')
    slices = []
    for line, peer in zip(raw.splitlines(keepends=True), ('runtime', 'migrator')):
        m = _object(line, (4 << 20) + 512)
        if set(m) != {'kind', 'peer', 'sha256', 'slice'} or m['kind'] != 'candidate' or m['peer'] != peer:
            raise ValueError('collection candidate envelope')
        v = m['slice']
        if (not isinstance(v, dict) or set(v) != {'profile', 'projection_contract', 'families'}
                or v['profile'] != 'pg18.6-complete-catalog-source-v1' or v['projection_contract'] != 1
                or type(v['projection_contract']) is not int
                or not isinstance(v['families'], dict) or set(v['families']) != FAMILIES):
            raise ValueError('collection complete profile required')
        wire = _wire(v)
        if len(wire) > 4 << 20 or not wire.isascii() or _hash(wire) != m['sha256'] or _wire(m) != line:
            raise ValueError('collection candidate digest')
        slices.append(wire)
    # Current-session peer field differs inside scope; exact full normalization
    # and native baseline admission remain the existing Go catalogscope task.
    return tuple(slices)


def execute(guest, artifacts_dir, pin, lease):
    validate(pin, artifacts_dir)
    _lease(guest, lease)
    c = guest.custody
    before = guest.inventory()
    if _hash(json.dumps(before, sort_keys=True).encode()) != lease['preparation'].get('final_inventory_sha256'):
        raise ValueError('collection same preparation inventory changed')
    _command(guest, SETUP, pin.sql, seconds=120)
    _lease(guest, lease)
    for path, raw in zip(PATHS, pin.artifacts):
        _stage(guest, path, raw, '0555')
    _stage(guest, SHARE+'/launch-v1.json', pin.bundle, '0444')
    seed = _seed(guest, pin, lease['preparation'])
    _stage(guest, SHARE+'/seed-v1.json', seed, '0444')
    audit = guest.audit(final=True, collection=True)
    if not audit.get('clean') or guest.inventory() != before:
        raise ValueError('collection postsetup audit/inventory changed')
    _postsetup(guest, pin, seed)
    # Each command above returns only after original transport/stdio/Wait joins.
    _lease(guest, lease)
    key, public = _collection_key(guest)
    config, known, known_raw = _collection_config(guest, lease, key)
    _restrict(guest, public)
    # No admin connection after this point. The original setup config must fail
    # public-key-only authentication, never fall back to password/agent/hostbased.
    code, denied_out, denied_err = c.run(['ssh', '-F', str(lease['config']), '-o', 'StrictHostKeyChecking=yes',
                        '-o', 'PreferredAuthentications=publickey', '-o', 'NumberOfPasswordPrompts=0',
                        'freebsd', 'true'], seconds=5, allowed=(255,))
    denial = b'root@127.0.0.1: Permission denied (publickey).'
    if code != 255 or denied_out or denied_err not in (denial+b'\n', denial+b'\r\n'):
        raise ValueError('collection setup key not revoked')
    lease['setup_key'].unlink()
    _lease(guest, lease)
    if _file(known, 65536) != known_raw:
        raise ValueError('collection instance host key changed')
    origin = time.monotonic()
    end = min(c.deadline, origin + 30)
    if end <= origin:
        raise ValueError('collection original wall expired')
    fixture = os.urandom(16).hex()  # Public fixture identifier, never auth material.
    wall_ns = time.time_ns()  # Capture wall BEFORE sampling remaining monotonic.
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise ValueError('collection admission wall expired')
    frame = _wire(dict(kind='fixture_admit', version=1, fixture_id=fixture,
                       launch_manifest_sha256=_hash(pin.bundle), seed_sha256=_hash(seed),
                       deadline_unix_ns=wall_ns + int(remaining*1e9)))
    if len(frame) > 512:
        raise ValueError('collection admission frame bound')
    code, out, err = c.run(['ssh', '-F', str(config), '-T', 'freebsd'], data=frame, seconds=30,
                            deadline=end, stdin_deadline=min(end, origin+1))
    if code != 0 or err or time.monotonic() >= end:
        raise ValueError('collection original channel failed')
    results = _candidates(out)
    _lease(guest, lease)
    validate(pin, artifacts_dir)
    result = {'scope': 'same-live-lease complete catalog candidates, pending outer teardown',
            'candidate_sha256': [_hash(v) for v in results], 'candidate_bytes': [len(v) for v in results],
            'native_catalog': False, 'installed_tool_admission': None,
            'bundle_sha256': _hash(pin.bundle), 'seed_sha256': _hash(seed), 'audit': audit}
    _lease(guest, lease)
    if time.monotonic() >= end:
        raise ValueError('collection final original wall expired')
    return result

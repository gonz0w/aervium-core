# SPDX-License-Identifier: BSD-3-Clause
"""Core #316 fixed LC04 stage, public fixtures and isolated shell predicates."""
import copy
import importlib.util
import json
import runpy
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location('catalog_collection', Path(__file__).parents[1] / 'catalog-collection.py')
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)


def candidate(peer, descriptor):
    return C._wire(dict(kind='candidate', peer=peer, sha256=C._hash(C._wire(descriptor)), slice=descriptor))


class FullBuildProfile(unittest.TestCase):
    @staticmethod
    def receipt(path):
        return C._object(C._file(C.ROOT / path, 4 << 20), 4 << 20)

    def test_offline_entry_inventory_closes_declared_dependencies_only(self):
        review = self.receipt('docs/testing/M2-installed-entry-review-2026-12-27.json')
        self.assertIsNone(review['admitted_profile'])
        self.assertIs(review['native_executed'], False)
        self.assertIs(review['index_signature_verified_offline'], True)
        receipt = json.loads((C.ROOT / C.DEPS).read_bytes())
        trust, = (r for r in receipt['repository_inputs_before_collector_removal']
                  if r['path'] == '/usr/share/keys/pkgbase-15/trusted/awskms-15')
        self.assertEqual(review['trust_file_sha256'], trust['sha256'])
        files = review['files']
        self.assertEqual({r['package'] for r in files.values()}, set(review['packages']))
        self.assertEqual({k for k, v in review['packages'].items() if v['matched_update_digest']},
                         {'FreeBSD-' + name for name in ('ssh', 'runtime', 'clibs', 'kerberos-lib', 'openssl-lib', 'libldns')})
        entries = {'/usr/sbin/sshd', '/usr/libexec/sshd-auth', '/usr/libexec/sshd-session', '/bin/sh', '/usr/bin/env'}
        loader = '/libexec/ld-elf.so.1'
        libraries = {}
        for path, row in files.items():
            self.assertNotIn('DT_RPATH', row)
            self.assertNotIn('DT_RUNPATH', row)
            if path in entries:
                self.assertEqual(row['interp'], loader)
            elif path != loader:
                name = Path(path).name
                self.assertEqual(row['DT_SONAME'], [name])
                self.assertNotIn(name, libraries)
                libraries[name] = path
        self.assertEqual(len(libraries), 22)
        # Independently decoded from the package program headers. A union
        # alone would still pass if env acquired sshd's libwrap dependency.
        common = {'libc.so.7', 'libsys.so.7'}
        environment = common | {'libutil.so.10'}
        ssh = environment | {
            'libcom_err.so.122', 'libcrypt.so.5', 'libcrypto.so.35',
            'libgssapi_krb5.so.122',
            'libk5crypto.so.122', 'libkrb5.so.122',
            'libkrb5support.so.122', 'libmd.so.7', 'libprivateldns.so.5',
            'libprivatessh.so.5', 'libssl.so.35', 'libthr.so.3', 'libz.so.6',
        }
        auth = ssh | {'libblocklist.so.0', 'libbsm.so.3', 'libpam.so.6'}
        expected = {
            '/usr/sbin/sshd': ssh | {'libwrap.so.6'},
            '/usr/libexec/sshd-auth': auth,
            '/usr/libexec/sshd-session': auth | {'libwrap.so.6'},
            '/bin/sh': common | {'libedit.so.8', 'libtinfow.so.9'},
            '/usr/bin/env': environment,
            loader: set(),
        }
        self.assertEqual(set(expected), entries | {loader})
        self.assertEqual(set(libraries), set().union(*expected.values()))
        for root, names in expected.items():
            with self.subTest(root=root):
                remaining = set(files[root].get('DT_NEEDED', []))
                reached = set()
                while remaining:
                    name = remaining.pop()
                    reached.add(name)
                    remaining.update(set(files[libraries[name]].get('DT_NEEDED', [])) - reached)
                self.assertEqual(reached, names)

        descriptor = C.ROOT / 'docs/milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json'
        runtime = json.loads(descriptor.read_bytes())['linked_library_hashes']
        shared = {r['canonical']: r for r in runtime if r['canonical'] in files}
        self.assertEqual(len(shared), 7)
        for path, row in shared.items():
            self.assertEqual((row['sha256'], row['bytes']), (files[path]['sha256'], files[path]['bytes']))

    def test_full_build_pair_uses_pinned_compiler(self):
        entries, worker = self.receipt(C.ENTRIES), self.receipt(C.WORKER)
        C._check_build_profile(entries, worker)
        self.assertEqual(entries['go'], (C.ROOT / '.go-version').read_text().strip())
        self.assertEqual(entries['go'], worker['go'])
        self.assertEqual(entries['go_binary_sha256'], worker['go_binary_sha256'])
        self.assertEqual(entries['base'], worker['base'])
        self.assertEqual([row['entry'] for row in entries['entries']], list(C.TOOLS[:3]))
        for receipt in (entries, worker):
            self.assertIs(receipt['native_executed'], False)
            self.assertIsNone(receipt['native_catalog_baseline'])
            self.assertIsNone(receipt['primitive_entry_profile'])

    def test_full_build_receipts_match_current_builder_inputs(self):
        for role, path in (('observer', C.ENTRIES), ('worker', C.WORKER)):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as directory:
                builder = runpy.run_path(str(C.ROOT / 'tools' / f'catalog-role-{role}.py'))
                copied = builder['prepare'](Path(directory) / 'module')
                self.assertEqual(C._source_rows(self.receipt(path)), copied)

    def test_public_fixture_source_is_bound_to_its_exact_bytes(self):
        name = 'internal/databaseworker/testdata/catalog-invented-public.json'
        expected = next(row for row in self.receipt(C.ENTRIES)['sources'] if row['path'] == name)
        self.assertEqual(C._source_rows({'sources': [expected]}), {name: expected['sha256']})
        with tempfile.TemporaryDirectory() as directory, patch.object(C, 'ROOT', Path(directory)):
            fixture = C.ROOT / name
            fixture.parent.mkdir(parents=True)
            for size in (4260864, 4260865, 4260866):
                with self.subTest(size=size):
                    with fixture.open('wb') as stream:
                        stream.truncate(size)
                    # A substitute must fail even with a matching replacement row.
                    row = dict(path=name, sha256=C._hash(fixture.read_bytes()))
                    with self.assertRaises(ValueError):
                        C._source_rows({'sources': [row]})
            other = C.ROOT / 'other.json'
            with other.open('wb') as stream:
                stream.truncate((4 << 20) + 1)
            with self.assertRaises(ValueError):
                C._source_rows({'sources': [dict(path=other.name, sha256=C._hash(other.read_bytes()))]})

    def test_full_build_rejects_previous_and_mixed_go_versions(self):
        entries, worker = self.receipt(C.ENTRIES), self.receipt(C.WORKER)
        for left, right in (('1.27.3', '1.27.3'), ('1.27.3', '1.27.5'),
                            ('1.27.5', '1.27.3'), ('1.27.4', '1.27.4')):
            with self.subTest(entries=left, worker=right):
                with self.assertRaisesRegex(ValueError, 'fixed build profile refused'):
                    C._check_build_profile(dict(entries, go=left), dict(worker, go=right))


class CollectionPure(unittest.TestCase):
    def test_absent_independent_profile_before_any_effect(self):
        custody = SimpleNamespace(run=Mock(side_effect=AssertionError('process effect')))
        with patch.object(C, '_file', side_effect=AssertionError('filesystem effect')):
            with self.assertRaisesRegex(ValueError, 'not admitted'):
                C.load(Path('/unused/artifacts'), custody, Path('/unused/signers'))
        custody.run.assert_not_called()

    def test_collection_checks_dependency_receipt_before_artifacts(self):
        # A synthetic profile supplies only the host checks under test. No
        # artifact, Git command or guest may be reached with a different pin.
        descriptor = C.ROOT / 'docs/milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json'
        profile = {
            'entry_build_receipt_sha256': C._hash((C.ROOT / C.ENTRIES).read_bytes()),
            'worker_build_receipt_sha256': C._hash((C.ROOT / C.WORKER).read_bytes()),
            'dependency_receipt_sha256': C._hash(descriptor.read_bytes()),
        }
        custody = SimpleNamespace(run=Mock(side_effect=AssertionError('process effect')))
        directory = Path('/unused/artifacts')
        read = C._file

        def source_only(path, cap):
            if path.parent == directory:
                self.fail('artifact opened with mismatched dependency receipt')
            return read(path, cap)

        with patch.object(C, '_profile', return_value=profile), patch.object(C, '_file', side_effect=source_only):
            with self.assertRaisesRegex(ValueError, 'dependency receipt'):
                C.load(directory, custody, Path('/unused/signers'))
        custody.run.assert_not_called()

    def test_original_live_handle_and_config_not_metadata_alias(self):
        process = SimpleNamespace(poll=lambda: None)
        config = Path('/unused/original-config')
        custody = SimpleNamespace(work=Path('/unused'), children=[process], terminal=False, deadline=200.)
        guest = SimpleNamespace(config=config, custody=custody)
        lease = dict(process=process, config=config, port=20000, setup_key=custody.work/'rotated.key', preparation={})
        with patch.object(C.time, 'monotonic', return_value=100.):
            C._lease(guest, lease)
            for field, value in (('process', SimpleNamespace(poll=lambda: None)),
                                 ('config', Path(str(config))), ('port', True), ('setup_key', Path('/unused/foreign'))):
                wrong = dict(lease, **{field: value})
                with self.subTest(field=field), self.assertRaises(ValueError): C._lease(guest, wrong)
            custody.terminal = True
            with self.assertRaises(ValueError): C._lease(guest, lease)

    def test_complete_envelope_canonical_hash_order_and_bounds(self):
        descriptor = dict(profile='pg18.6-complete-catalog-source-v1', projection_contract=1,
                          families={k: [] for k in C.FAMILIES})
        raw = candidate('runtime', descriptor) + candidate('migrator', descriptor)
        self.assertEqual(C._candidates(raw), (C._wire(descriptor), C._wire(descriptor)))
        wrong = copy.deepcopy(descriptor); del wrong['families']['columns']
        for value in (raw[:-1], raw+raw, raw.replace(b'runtime', b'migrator', 1),
                      raw.replace(b'"sha256":"', b'"sha256":"0', 1),
                      candidate('runtime', wrong)+candidate('migrator', descriptor),
                      raw.replace(b'"projection_contract":1', b'"projection_contract":1.0', 1),
                      raw.replace(b'"projection_contract":1', b'"projection_contract":true', 1),
                      raw.replace(b'"projection_contract":1', b'"projection_contract":1,"projection_contract":1', 1),
                      raw.replace(b'{"kind"', b'{ "kind"', 1)):
            with self.subTest(value=value[:60]), self.assertRaises(ValueError): C._candidates(value)
        with patch.object(C, 'OUTPUT_CAP', len(raw)-1), self.assertRaises(ValueError): C._candidates(raw)
        with self.assertRaises(ValueError): C._object(b'{"a":'+b'['*20+b']'*20+b'}', 100)

    def test_full_profile_and_contract_required_on_each_peer(self):
        current = dict(profile='pg18.6-complete-catalog-source-v1', projection_contract=1,
                       families={k: [] for k in C.FAMILIES})
        valid = candidate('runtime', current) + candidate('migrator', current)
        self.assertEqual(C._candidates(valid), (C._wire(current), C._wire(current)))
        for change in (
            dict(profile='pg18.7-complete-catalog-source-v1'),
            dict(profile='pg18.6-initial-four-role-v1'),
            dict(projection_contract=0), dict(projection_contract=2),
            dict(projection_contract=True), dict(projection_contract=1.0),
        ):
            altered = dict(current, **change)
            # Recompute each envelope digest so a stale hash cannot mask a
            # missing version check, including when both peers agree.
            for peers, left, right in (('runtime', altered, current),
                                       ('migrator', current, altered),
                                       ('both', altered, altered)):
                with self.subTest(change=change, peers=peers):
                    raw = candidate('runtime', left) + candidate('migrator', right)
                    with self.assertRaises(ValueError):
                        C._candidates(raw)

    def test_fixed_setup_has_no_process_recovery_or_hidden_product_install(self):
        self.assertIn('server=$!', C.SETUP)
        self.assertIn('kill -INT "$server"; wait "$server"', C.SETUP)
        self.assertIn('trap \'abort\' EXIT HUP INT TERM', C.SETUP)
        self.assertIn('abort() { trap - EXIT HUP INT TERM; stop; exit 1; }', C.SETUP)
        self.assertIn('stopped=1; kill -INT', C.SETUP)
        self.assertLess(C.SETUP.index('chmod 0400'), C.SETUP.index('/usr/local/bin/psql'))
        self.assertNotIn('pg_ctl', C.SETUP)
        self.assertNotIn('killall', C.SETUP)
        self.assertNotIn('pkill', C.SETUP)
        self.assertNotIn('aervium-ctl', C.SETUP)
        self.assertNotIn('cat /etc/pwd.db', C.SETUP)

    def test_checked_in_invented_full_descriptor_transport(self):
        # Source data only; explicitly NOT an observed native installation.
        fixture = json.loads((C.ROOT/'internal/databaseworker/testdata/catalog-invented-public.json').read_bytes())
        self.assertEqual(fixture['notice'], 'INVENTED PUBLIC SOURCE METADATA; NOT A NATIVE PROFILE OR AUTHORITY')
        descriptor = fixture['descriptor']
        raw = candidate('runtime', descriptor)+candidate('migrator', descriptor)
        self.assertEqual(C._candidates(raw), (C._wire(descriptor), C._wire(descriptor)))

    def test_entry_chain_requires_independent_source_and_fixed_paths(self):
        paths = {'launch_env': '/usr/bin/env', 'login_shell': '/bin/sh', 'sshd': '/usr/sbin/sshd',
                 'sshd_session': '/usr/libexec/sshd-session', 'sshd_auth': '/usr/libexec/sshd-auth',
                 'entry_loader': '/libexec/ld-elf.so.1'}
        profile = {key + '_sha256': 'a'*64 for key in ('entry_build_receipt', 'worker_build_receipt',
                   'native_profile', 'packet_profile', 'observer_budget', 'dependency_receipt', 'notices')}
        profile.update({key: dict(path=path, bytes=1, sha256='b'*64, source_receipt_sha256='c'*64)
                        for key, path in paths.items()})
        with patch.object(C, '_ACCEPTED_ENTRY', profile):
            self.assertEqual(C._profile(), profile)
        for key in paths:
            missing = profile.copy()
            del missing[key]
            with patch.object(C, '_ACCEPTED_ENTRY', missing), self.assertRaises(ValueError):
                C._profile()
            for fault in (dict(path='/tmp/other'), dict(bytes=True), dict(sha256=None), dict(source_receipt_sha256='')):
                altered = {**profile, key: {**profile[key], **fault}}
                with patch.object(C, '_ACCEPTED_ENTRY', altered), self.assertRaisesRegex(ValueError, 'entry chain'):
                    C._profile()

    def test_public_login_shell_before_setup_and_key_transition(self):
        with patch.object(C, '_command') as command:
            C._restrict(object(), b'public placeholder')
        restricted = command.call_args.args[1]
        guard = C.PUBLIC_LOGIN
        self.assertLess(C.SETUP.index(guard), C.SETUP.index('pw usermod root'))
        self.assertLess(C.SETUP.index('pw usermod postgres'), C.SETUP.rindex(guard))
        self.assertLess(C.SETUP.rindex(guard), C.SETUP.index('/usr/local/bin/initdb'))
        self.assertLess(restricted.index(guard), restricted.index(': > /root/.ssh/authorized_keys'))
        self.assertNotIn('getent', guard)
        for private in ('master.passwd', 'pwd.db', 'spwd.db'):
            self.assertNotIn(private, guard)

        for script in (C.SETUP, restricted):
            subprocess.run(['/bin/sh', '-n'], input=script.encode(), timeout=5, check=True)
        # No account lookup. Substitute an invented public file and simulate
        # FreeBSD stat output. The original input must survive for SQL/key use.
        check = guard.replace('/etc/passwd', './public')
        self.assertNotIn('/etc/', check)
        stub = """set -eu
stat() {
  case "$2" in
    %u:%g:%Lp:%l) echo "$meta" ;;
    %z) echo "$size" ;;
    *) exit 2 ;;
  esac
  return "$status"
}
"""
        def verify(rows, ok, meta='0:0:644:1', size='100', status='0'):
            with tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / 'public').write_bytes(rows)
                result = subprocess.run(['/bin/sh', '-c', stub + check + 'cat'], cwd=tmp,
                                        input=b'pending', capture_output=True, timeout=5, check=False,
                                        env={'PATH': '/usr/bin:/bin', 'meta': meta, 'size': size, 'status': status})
            self.assertEqual((result.returncode == 0, result.stdout, result.stderr),
                             (ok, b'pending' if ok else b'', b''))

        root = b'root:*:0:0:Root:/root:/bin/sh\n'
        alias = b'toor:*:0:0:Alias:/root:\n'
        for rows, ok in ((root + alias, True), (alias, False), (root * 2, False),
                         (root.replace(b'/bin/sh', b'/bin/csh'), False),
                         (root.replace(b'/bin/sh', b''), False),
                         (root.replace(b'/root', b'/tmp'), False),
                         (root.replace(b':0:', b':00:'), False),
                         (root.replace(b':0:0:', b':0:1:'), False),
                         (root.replace(b'/bin/sh', b'/bin/sh:extra'), False)):
            with self.subTest(rows=rows):
                verify(rows, ok)
        verify(root, False, meta='0:0:666:1')
        verify(root, False, meta='0:0:644:2')
        verify(root, False, size='1048577')
        verify(root, False, size='0')
        verify(root, False, status='1')

    def test_effective_sshd_refuses_failed_producer_and_policy_drift(self):
        with patch.object(C, '_command') as command:
            C._restrict(object(), b'public placeholder')
        script = command.call_args.args[1]
        source = '/usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1'
        # Isolate the read-only check. Substitute a fake producer before running
        # any shell. Neither sshd nor the surrounding key operations run.
        check = script.split('/usr/sbin/sshd -t\n')[1].split('# The sole effective')[0]
        self.assertIn('AllowStreamLocalForwarding no\n', script)
        self.assertEqual(check.count(source), 1)
        check = check.replace(source, 'emit_fixture')
        self.assertNotIn('/usr/sbin/', check)
        self.assertNotIn('/root/', check)
        policy = b"""sshdsessionpath /usr/libexec/sshd-session
sshdauthpath /usr/libexec/sshd-auth
chrootdirectory none
forcecommand none
authenticationmethods publickey
permitrootlogin forced-commands-only
pubkeyauthentication yes
authorizedkeysfile .ssh/authorized_keys
authorizedkeyscommand none
trustedusercakeys none
passwordauthentication no
kbdinteractiveauthentication no
hostbasedauthentication no
permituserenvironment no
permituserrc no
allowagentforwarding no
allowtcpforwarding no
allowstreamlocalforwarding no
x11forwarding no
permittunnel no
permittty no
allowusers root
usepam no
"""
        for data, status, ok in ((policy, 0, True), (policy, 1, False),
                                 (policy + b'acceptenv LANG\n', 0, False),
                                 (policy + b'setenv LANG=bad\n', 0, False),
                                 (policy.replace(b'forcecommand none', b'forcecommand alternate'), 0, False),
                                 (policy.replace(b'chrootdirectory none', b'chrootdirectory /'), 0, False),
                                 (policy.replace(b'/usr/libexec/sshd-auth', b'/tmp/other'), 0, False),
                                 (policy.replace(b'/usr/libexec/sshd-session', b'/tmp/other'), 0, False),
                                 (policy + b'permittty no\n', 0, False),
                                 (policy.replace(b'allowstreamlocalforwarding no', b'allowstreamlocalforwarding yes'), 0, False),
                                 (policy.replace(b'permituserrc no\n', b''), 0, False),
                                 (policy.replace(b'allowusers root', b'allowusers root other'), 0, False)):
            with self.subTest(data=data, status=status):
                stub = 'set -eu\nemit_fixture() { cat; return "$status"; }\n'
                result = subprocess.run(['/bin/sh', '-c', stub + check], input=data, capture_output=True,
                                        env={'PATH': '/usr/bin:/bin', 'status': str(status)}, timeout=5, check=False)
                self.assertEqual((result.returncode == 0, result.stdout, result.stderr), (ok, b'', b''))

    def test_setup_authentication_removed_before_collection_entry(self):
        with patch.object(C, '_command', return_value=b'') as command:
            C._restrict(object(), b'opaque test placeholder; no key parser')
        script = command.call_args.args[1]
        self.assertLess(script.index(': > /root/.ssh/authorized_keys'), script.index('/usr/sbin/sshd -T'))
        self.assertLess(script.index('/usr/sbin/sshd -T'), script.index('test ! -s /root/.ssh/authorized_keys'))
        self.assertLess(script.index('test ! -s /root/.ssh/authorized_keys'), script.index('cat > /root/.ssh/authorized_keys'))
        self.assertLess(script.index('cat > /root/.ssh/authorized_keys'), script.index('/usr/sbin/service sshd reload'))

    def test_nonqualified_root_groups_refuse_before_metadata_acquisition(self):
        rows = [b'0\n0\n0 1\n', b'101\n201\n201 301 302\n',
                b'102\n202\n202 301 302\n', b'103\n203\n203 302\n',
                b'aerviumctl:*:301:aervium,aervium_migrate\n',
                b'aerviumdb:*:302:aervium,aervium_migrate,postgres\n']
        with patch.object(C, '_command', side_effect=rows) as command:
            with self.assertRaisesRegex(ValueError, 'root/group profile'): C._seed(object(), None, {})
        self.assertEqual(command.call_count, 6)
        self.assertFalse(any('stat ' in c.args[1] for c in command.call_args_list))

    @staticmethod
    def runtime_files(receipt):
        rows = C._object(receipt, 4 << 20, receipt=True)
        files = {'/usr/local/bin/' + r['name']: (r['sha256'], r['bytes'])
                 for r in rows['executable_hashes']}
        files.update({r['path']: (r['sha256'], r['bytes']) for r in rows['linked_library_hashes']})
        return files

    def test_postsetup_sources_match_reviewed_pins_not_current_observations(self):
        dependency_raw = (C.ROOT / C.DEPS).read_bytes()
        profile = dict(dependency_receipt_sha256=C._hash(dependency_raw),
                       **{k: {'sha256': 'f'*64, 'bytes': 1} for k in C._ENTRY_PATHS})
        pin = C._Pin(profile, (), (b'public binary',)*4, b'public bundle', b'', Path('/unused'))
        with patch.object(C, '_file', return_value=dependency_raw + b'\n'), patch.object(C, '_command') as command:
            with self.assertRaisesRegex(ValueError, 'dependency receipt'):
                C._postsetup(object(), pin, b'public seed')
            command.assert_not_called()
        expected = self.runtime_files(dependency_raw)
        expected.update({p: (C._hash(b'public binary'), len(b'public binary')) for p in C.PATHS})
        expected.update({p: ('f'*64, 1) for p in C._ENTRY_PATHS.values()})
        expected.update({C.SHARE+'/launch-v1.json': (C._hash(pin.bundle), len(pin.bundle)),
                         C.SHARE+'/seed-v1.json': (C._hash(b'public seed'), len(b'public seed'))})

        def check(files):
            raw = ''.join(f'{digest}\n{size}\n' for _, (digest, size) in sorted(files.items())).encode()
            with patch.object(C, '_command', return_value=raw) as command:
                C._postsetup(object(), pin, b'public seed')
                self.assertEqual(command.call_args.args[1].count('sha256 -q '), 37)
                self.assertEqual(command.call_args.args[1].count('stat -f %z '), 37)

        check(expected)
        for path in C._ENTRY_PATHS.values():
            for wrong in (('e'*64, 1), ('f'*64, 2)):
                with self.subTest(path=path, wrong=wrong), self.assertRaisesRegex(ValueError, 'substitution'):
                    check({**expected, path: wrong})

        # P8 passed with a separately scoped runtime. Even one real changed
        # file must prevent collection under the historical admission.
        receipt = C.ROOT / 'docs/milestones/M2-bootstrap-control-plane/dependency-fd-runtime-receipt-2026-11-29.json'
        descriptor = self.runtime_files(receipt.read_bytes())
        self.assertEqual(descriptor.keys(), self.runtime_files(dependency_raw).keys())
        changed = {path: pair for path, pair in descriptor.items() if pair != expected[path]}
        expected_changes = {'/usr/local/bin/' + name for name in
                            ('postgres', 'psql', 'pg_dump', 'pg_restore', 'initdb', 'pg_ctl')}
        expected_changes.update(('/lib/libcrypto.so.35', '/usr/lib/libssl.so.35', '/usr/local/lib/libpq.so.5'))
        self.assertEqual(set(changed), expected_changes)
        for path, (digest, size) in changed.items():
            old_digest, old_size = expected[path]
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, 'substitution'):
                    check({**expected, path: (digest, old_size)})
                self.assertNotEqual(digest, old_digest)
                self.assertNotEqual(size, old_size)
                with self.assertRaisesRegex(ValueError, 'substitution'):
                    check({**expected, path: (old_digest, size)})
        with self.assertRaisesRegex(ValueError, 'substitution'):
            check({**expected, **descriptor})

    def run_stage(self, fault=None):
        events, calls = [], []
        now = [100.]
        work = Path('/unused')
        process = SimpleNamespace(poll=lambda: None)
        config = Path('/unused/original-config')
        key = Mock(spec=Path); key.__str__ = Mock(return_value='/unused/collection.key')
        setup = work/'rotated.key'
        prep = {'final_inventory_sha256': C._hash(json.dumps({'packages': 'fixed'}, sort_keys=True).encode())}
        custody = SimpleNamespace(work=work, children=[process], terminal=False, deadline=150.)
        guest = SimpleNamespace(custody=custody, config=config,
                                inventory=lambda: {'packages': 'fixed'},
                                audit=lambda **kwargs: events.append(('audit', kwargs)) or {'clean': True})
        lease = dict(process=process, config=config, port=20000, setup_key=setup, preparation=prep)
        pin = C._Pin(None, (), (b'public-binary',)*4, b'public-bundle', b'public-SQL', Path('/unused/artifacts'))
        descriptor = dict(profile='pg18.6-complete-catalog-source-v1', projection_contract=1,
                          families={k: [] for k in C.FAMILIES})
        output = candidate('runtime', descriptor)+candidate('migrator', descriptor)
        def run(argv, **kwargs):
            calls.append((argv, kwargs)); events.append(('channel' if len(calls)==2 else 'revocation',))
            if fault == 'revocation' and len(calls)==1: return 0, b'', b''
            if len(calls)==1:
                return 255, b'', b'Connection refused\n' if fault == 'transport' else b'root@127.0.0.1: Permission denied (publickey).\r\n'
            if fault == 'late': now[0] = 131.
            return 0, output, b'bad' if fault == 'stderr' else b''
        custody.run = run
        def command(_guest, script, data=None, seconds=120):
            self.assertIs(script, C.SETUP); self.assertIs(_guest, guest)
            events.append(('setup',))
            if fault == 'setup': raise ValueError('intercepted')
            return b''
        def stage(_guest, path, raw, mode):
            events.append(('stage', path, mode))
            if fault == 'stage': raise ValueError('intercepted')
        def seed(*args): events.append(('seed',)); return b'public-seed'
        def restrict(*args): events.append(('restrict',))
        def fixture_id(_):
            if fault == 'generation-delay': now[0] += .4
            return b'public-fixture!!'
        def validate(*_):
            events.append(('validate',))
            if fault == 'late-validation' and events.count(('validate',)) == 2:
                now[0] = 131.
        actual_hash = C._hash
        def digest(raw):
            if fault == 'late-hash' and events.count(('validate',)) == 2:
                now[0] = 131.
            return actual_hash(raw)
        collection_config = Path('/unused/collection_ssh_config')
        with patch.object(C, 'validate', side_effect=validate), \
                patch.object(C, '_command', side_effect=command), patch.object(C, '_stage', side_effect=stage), \
                patch.object(C, '_seed', side_effect=seed), \
                patch.object(C, '_collection_key', return_value=(key, object())), \
                patch.object(C, '_collection_config', return_value=(collection_config, Path('/unused/collection_known_hosts'), b'public-host-metadata')), \
                patch.object(C, '_restrict', side_effect=restrict), \
                patch.object(C, '_postsetup', side_effect=lambda *_: events.append(('postsetup-pins',))), \
                patch.object(C, '_file', return_value=b'public-host-metadata'), \
                patch.object(Path, 'unlink', side_effect=lambda *_: events.append(('discard-setup',))), \
                patch.object(C.time, 'monotonic', side_effect=lambda: now[0]), \
                patch.object(C.time, 'time_ns', side_effect=lambda:int(now[0]*1e9)), \
                patch.object(C, '_hash', side_effect=digest), \
                patch.object(C.os, 'urandom', side_effect=fixture_id):
            try: result, error = C.execute(guest, pin.directory, pin, lease), None
            except ValueError as e: result, error = None, e
        return result, error, events, calls

    def test_same_lease_stage_order_and_original_channel_deadlines(self):
        result, error, events, calls = self.run_stage()
        self.assertIsNone(error)
        kinds = [e[0] for e in events]
        self.assertLess(kinds.index('setup'), kinds.index('stage'))
        self.assertLess(kinds.index('seed'), kinds.index('restrict'))
        self.assertLess(kinds.index('audit'), kinds.index('restrict'))
        self.assertLess(kinds.index('postsetup-pins'), kinds.index('restrict'))
        self.assertLess(kinds.index('restrict'), kinds.index('revocation'))
        self.assertLess(kinds.index('revocation'), kinds.index('discard-setup'))
        self.assertLess(kinds.index('discard-setup'), kinds.index('channel'))
        self.assertEqual(calls[1][0], ['ssh', '-F', '/unused/collection_ssh_config', '-T', 'freebsd'])
        self.assertEqual(calls[1][1]['deadline'], 130.)
        self.assertEqual(calls[1][1]['stdin_deadline'], 101.)
        frame = json.loads(calls[1][1]['data'])
        self.assertEqual(frame['deadline_unix_ns'], 130_000_000_000)
        self.assertFalse(result['native_catalog'])
        self.assertIsNone(result['installed_tool_admission'])
        self.assertIn('pending outer teardown', result['scope'])

    def test_admission_generation_delay_cannot_renew_serialized_wall(self):
        result, error, _, calls = self.run_stage('generation-delay')
        self.assertIsNone(error); self.assertIsNotNone(result)
        frame = json.loads(calls[1][1]['data'])
        self.assertLessEqual(frame['deadline_unix_ns'], 130_000_000_000)
        self.assertGreater(frame['deadline_unix_ns'], 129_999_999_990)
        self.assertEqual(calls[1][1]['deadline'], 130.)

    def test_failed_setup_transition_channel_or_late_response_never_returns_candidates(self):
        for fault in ('setup', 'stage', 'revocation', 'transport', 'stderr', 'late', 'late-validation', 'late-hash'):
            with self.subTest(fault=fault):
                result, error, events, calls = self.run_stage(fault)
                self.assertIsNone(result); self.assertIsNotNone(error)
                if fault in ('setup', 'stage'): self.assertEqual(calls, [])
                if fault in ('revocation', 'transport'): self.assertEqual(len(calls), 1)


if __name__ == '__main__':
    unittest.main()

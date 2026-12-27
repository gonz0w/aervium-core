# SPDX-License-Identifier: BSD-3-Clause
"""Independent hostile inventory/plan fixtures and actual host process joins."""
import copy
import gzip
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('catalog_builder', Path(__file__).resolve().parents[1] / 'catalog-builder.py')
B = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B)

BEFORE = (b'FreeBSD-runtime\t15.1\tbase/FreeBSD-runtime\t0\n'
          b'pkg\t2.4\tports-mgmt/pkg\t0\n'
          b'python312\t3.12.14\tlang/python312\t0\n'
          b'py312-setuptools\t80.0\tdevel/py-setuptools\t1\n'
          b'expat\t2.8.4\ttextproc/expat2\t1\n')
FORWARD = (b'python312\texpat\t2.8.4\ttextproc/expat2\n'
           b'py312-setuptools\tpython312\t3.12.14\tlang/python312\n'
           b'FreeBSD-runtime\t\t\t\npkg\t\t\t\nexpat\t\t\t\n')
REVERSE = (b'expat\tpython312\t3.12.14\tlang/python312\n'
           b'python312\tpy312-setuptools\t80.0\tdevel/py-setuptools\n'
           b'FreeBSD-runtime\t\t\t\npkg\t\t\t\npy312-setuptools\t\t\t\n')
DRY = (b'The following 3 package(s) will be affected (of 0 checked):\n\n'
       b'Installed packages to be REMOVED:\n'
       b'\texpat: 2.8.4\n\tpy312-setuptools: 80.0\n\tpython312: 3.12.14\n\n'
       b'Number of packages to be removed: 3\n\nThe operation will free 200 MiB.\n')


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.before = B.inventory(BEFORE, FORWARD, REVERSE)
        self.expected = B.expected_runtime()

    def test_full_dependency_plan_and_exact_after_reconcile(self):
        wanted = ['expat', 'py312-setuptools', 'python312']
        self.assertEqual(B.plan(self.before, self.expected), wanted)
        self.assertEqual(B.removal(DRY, self.before, wanted), wanted)
        after = {n: p for n, p in self.before.items() if n not in wanted}
        B.after_removal(self.before, after, wanted)
        self.assertEqual(self.before['python312']['deps'], ['expat'])

    def test_rejects_duplicates_truncation_nonascii_controls_and_shell_text(self):
        for raw in (BEFORE + BEFORE, BEFORE[:-1], BEFORE.replace(b'pkg\t', b'pkg;id\t', 1),
                    BEFORE.replace(b'2.4', b'2\r.4'), BEFORE.replace(b'2.4', b'\xff'),
                    BEFORE.replace(b'ports-mgmt/pkg', b'base/FreeBSD-pkg'), b'',
                    BEFORE.replace(b'pkg\t2.4', b'-pkg\t2.4'), BEFORE.replace(b'2.4', b'x' * 257)):
            with self.subTest(raw=raw[:80]), self.assertRaises(ValueError):
                B.inventory(raw, FORWARD, REVERSE)

    def test_exact_and_one_over_inventory_budgets(self):
        with patch.object(B, 'PACKAGES', 5), patch.object(B, 'EDGES', 2), patch.object(B, 'LIMIT', len(BEFORE)):
            B.inventory(BEFORE, FORWARD, REVERSE)
            with self.assertRaises(B.Refusal):
                B.inventory(BEFORE + b'\n', FORWARD, REVERSE)
        with patch.object(B, 'PACKAGES', 4), self.assertRaises(B.Refusal):
            B.inventory(BEFORE, FORWARD, REVERSE)
        with patch.object(B, 'EDGES', 1), self.assertRaises(B.Refusal):
            B.inventory(BEFORE, FORWARD, REVERSE)

    def test_missing_conflicting_or_asymmetric_edges_reject(self):
        for forward, reverse in ((FORWARD, b''), (FORWARD + FORWARD, REVERSE),
                                 (FORWARD.replace(b'2.8.4', b'2.8.5'), REVERSE),
                                 (FORWARD.replace(b'\texpat\t', b'\tmissing\t'), REVERSE),
                                 (FORWARD, REVERSE.replace(b'lang/', b'wrong/'))):
            with self.subTest(forward=forward, reverse=reverse), self.assertRaises(B.Refusal):
                B.inventory(BEFORE, forward, reverse)

    def test_native_query_empty_dependency_placeholders_are_explicit_complete_and_unique(self):
        self.assertEqual(self.before['expat']['deps'], [])
        for forward in (FORWARD.replace(b'expat\t\t\t\n', b''),
                        FORWARD + b'expat\t\t\t\n', FORWARD + b'python312\t\t\t\n',
                        FORWARD.replace(b'expat\t\t\t\n', b'expat\t\t2.8.4\t\n')):
            with self.subTest(forward=forward), self.assertRaises(B.Refusal):
                B.inventory(BEFORE, forward, REVERSE)

    def test_protected_reverse_dependency_blocks_expat_removal(self):
        self.before['pkg']['deps'] = ['expat']
        with self.assertRaises(B.Refusal):
            B.plan(self.before, self.expected)

    def test_existing_runtime_version_or_closure_drift_rejects(self):
        e = self.expected['postgresql18-client']
        for version, deps in (('18.5', ['libedit']), (e['version'], ['expat'])):
            p = copy.deepcopy(self.before)
            p['postgresql18-client'] = {'version': version, 'origin': e['origin'], 'automatic': False, 'deps': deps}
            with self.assertRaises(B.Refusal):
                B.plan(p, self.expected)

    def test_dry_run_must_match_all_identities_and_only_removal(self):
        wanted = B.plan(self.before, self.expected)
        for raw in (DRY.replace(b'2.8.4', b'2.8.5'), DRY.replace(b'expat: 2.8.4', b'pkg: 2.4'),
                    DRY.replace(b'REMOVED', b'UPGRADED'), DRY + b'\tpython312: 3.12.14\n',
                    DRY + b'Installed packages to be INSTALLED:\n', DRY.replace(b'\texpat: 2.8.4\n', b''),
                    DRY.replace(b'removed: 3', b'removed: 30'),
                    DRY + b'PRIVATE_CANARY\n'):
            with self.subTest(raw=raw[:80]), self.assertRaises(B.Refusal):
                B.removal(raw, self.before, wanted)

    def test_native_deinstallation_header_and_zero_conflicts_reconcile_exact_count(self):
        native = DRY.replace(b'The following 3 package(s) will be affected (of 0 checked):',
                             b'Checking integrity... done (0 conflicting)\nDeinstallation has been requested for the following 3 packages (of 0 packages in the universe):')
        self.assertEqual(B.removal(native, self.before, ['expat', 'py312-setuptools', 'python312']), ['expat', 'py312-setuptools', 'python312'])
        for raw in (native.replace(b'0 conflicting', b'1 conflicting'), native.replace(b'following 3 packages', b'following 4 packages')):
            with self.subTest(raw=raw[:80]), self.assertRaises(B.Refusal):
                B.removal(raw, self.before, ['expat', 'py312-setuptools', 'python312'])

    def test_after_cannot_hide_extra_removal_install_upgrade_or_metadata_change(self):
        removed = B.plan(self.before, self.expected)
        good = {n: p for n, p in self.before.items() if n not in removed}
        for altered in ({'pkg': good['pkg']}, {**good, 'expat': self.before['expat']},
                        {**good, 'pkg': {**good['pkg'], 'version': '2.5'}},
                        {**good, 'pkg': {**good['pkg'], 'automatic': True}}):
            with self.subTest(after=altered), self.assertRaises(B.Refusal):
                B.after_removal(self.before, altered, removed)

    def test_final_inventory_preserves_pkg_and_exact_runtime(self):
        good = {n: p for n, p in self.before.items() if n not in B.plan(self.before, self.expected)}
        for n, e in self.expected.items():
            good[n] = {'version': e['version'], 'origin': e['origin'], 'automatic': False, 'deps': sorted(e.get('deps', {}))}
        B.final_inventory(self.before, good, self.expected)
        for n in ['pkg', 'icu', 'postgresql18-server']:
            altered = copy.deepcopy(good)
            altered[n]['version'] += '_1'
            with self.subTest(package=n), self.assertRaises(B.Refusal):
                B.final_inventory(self.before, altered, self.expected)

    def test_archive_tampering_symlink_size_and_readonly_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'input'
            p.write_bytes(b'candidate')
            expected = hashlib.sha256(b'candidate').hexdigest()
            B.verify_file(p, expected)
            with self.assertRaises(B.Refusal):
                B.verify_file(p, expected, readonly=True)
            p.chmod(0o400)
            B.verify_file(p, expected, readonly=True)
            link = Path(tmp) / 'link'; link.symlink_to(p)
            for path, sha in ((link, expected), (p, '0' * 64)):
                with self.assertRaises(B.Refusal):
                    B.verify_file(path, sha)

    def test_package_manifest_rejects_ambiguous_or_unbounded_structure(self):
        self.assertEqual(B.manifest(b'{"name":"icu","deps":{}}'), {'name': 'icu', 'deps': {}})
        self.assertEqual(B.manifest(b'[{"name":"icu","deps":{}}]'), {'name': 'icu', 'deps': {}})
        for raw in (b'{"name":"icu","name":"pkg"}', b'[]', b'[{},{}]', b'{"x":NaN}',
                    b'{"x":', b'{"x":"' + b'x' * ((1 << 20) + 1) + b'"}'):
            with self.subTest(raw=raw[:60]), self.assertRaises(ValueError):
                B.manifest(raw)
        with patch.object(B.json, 'loads', side_effect=AssertionError('decoder reached')), self.assertRaises(B.Refusal):
            B.manifest(b'[' * 33 + b'0' + b']' * 33)
        with patch.object(B, 'EDGES', 2), self.assertRaises(B.Refusal):
            B.manifest(b'{"x":[{}]}')


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.work = Path(self.tmp.name)
        self.custodies = []

    def custody(self, seconds=10, limit=B.LIMIT):
        c = B.Custody(self.work, seconds=seconds, limit=limit)
        self.custodies.append(c)
        return c

    def tearDown(self):
        for c in self.custodies:
            c.close()
            self.assertTrue(all(p.poll() is not None for p in c.children))
            # Test-owned recovery only after all real children have exited.
            B.LIVE.discard(c)
        self.tmp.cleanup()

    def test_actual_duplex_child_wait_eof_and_sanitized_environment(self):
        c = self.custody()
        code = 'import sys,os;data=sys.stdin.buffer.read();sys.stdout.buffer.write(data);sys.stderr.write(str(any(k.startswith(("AWS_","GH_","PG","GITHUB_","PYTHON")) or k=="SSH_AUTH_SOCK" for k in os.environ)))'
        with patch.dict(os.environ, {'AWS_SECRET_ACCESS_KEY': 'PRIVATE_CANARY', 'PGPASSWORD': 'PRIVATE_CANARY', 'SSH_AUTH_SOCK': 'PRIVATE_CANARY'}):
            status, out, err = c.run([sys.executable, '-c', code], data=b'duplex' * 20000)
        self.assertEqual((status, out, err), (0, b'duplex' * 20000, b'False'))
        self.assertTrue(c.records[0]['joined'])
        self.assertTrue(c.close())
        self.assertNotIn(c, B.LIVE)

    def test_empty_input_and_identical_exit_cannot_establish_entry(self):
        # Synthetic local programs only. One checks clean input EOF and the
        # other ignores stdin. The transport receipt alone cannot tell which.
        check = 'import sys; raise SystemExit(7 if sys.stdin.buffer.read(1) == b"" else 8)'
        ignore = 'raise SystemExit(7)'
        c = self.custody()
        for command, data, expected in ((check, b'', 7), (ignore, b'', 7),
                                        (check, b'x', 8), (ignore, b'x', 7)):
            with self.subTest(command=command, data=data):
                result = c.run([sys.executable, '-I', '-c', command], data=data, allowed=(7, 8))
                self.assertEqual(result, (expected, b'', b''))
                self.assertTrue(c.records[-1]['joined'])
                self.assertEqual(c.children[-1].poll(), expected)
        first, second = (dict(record) for record in c.records[:2])
        self.assertNotEqual(first.pop('index'), second.pop('index'))
        self.assertEqual(first, second)
        self.assertTrue(c.close())

    def test_actual_exact_output_and_one_over_are_distinct(self):
        for size, passing in ((1024, True), (1025, False)):
            c = self.custody(limit=1024)
            command = [sys.executable, '-c', f'import sys;sys.stdout.buffer.write(b"x"*{size})']
            if passing:
                self.assertEqual(len(c.run(command)[1]), 1024)
            else:
                with self.assertRaises(B.Refusal):
                    c.run(command)
                self.assertTrue(c.terminal)
                self.assertFalse(c.close())
                self.assertIn(c, B.LIVE)
                with self.assertRaises(B.Refusal):
                    c.run([sys.executable, '-c', 'pass'])

    def test_stderr_and_stdout_share_one_response_budget(self):
        c = self.custody(limit=1024)
        with self.assertRaises(B.Refusal):
            c.run([sys.executable, '-c', 'import sys;sys.stdout.buffer.write(b"x"*512);sys.stderr.buffer.write(b"x"*513)'])
        self.assertTrue(c.terminal)

    def test_actual_timeout_reaps_child_without_late_success_or_retention_release(self):
        c = self.custody()
        with self.assertRaises(B.Refusal):
            c.run([sys.executable, '-c', 'import time;time.sleep(30)'], seconds=.1)
        self.assertTrue(c.terminal)
        self.assertFalse(c.records[0]['joined'])
        self.assertFalse(c.close())
        self.assertIn(c, B.LIVE)
        self.assertIsNotNone(c.children[0].poll())

    def test_overall_watchdog_kills_owned_child_independently(self):
        c = self.custody(seconds=.15)
        child = c.start([sys.executable, '-c', 'import time;time.sleep(30)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        child.wait(timeout=3)
        self.assertTrue(c.terminal)
        self.assertTrue(c.close())
        with self.assertRaises(B.Refusal):
            c.start([sys.executable, '-c', 'pass'])

    def test_failed_start_and_rejected_exit_are_terminal_but_confirmed_join_is_distinct(self):
        c = self.custody()
        with self.assertRaises(OSError):
            c.run(['/nonexistent/aervium-test-child'])
        self.assertEqual(c.pending, 0)
        self.assertTrue(c.terminal)
        self.assertTrue(c.close())
        c = self.custody()
        with self.assertRaises(B.Refusal):
            c.run([sys.executable, '-c', 'raise SystemExit(7)'])
        self.assertTrue(c.records[0]['joined'])
        self.assertEqual(c.records[0]['exit'], 7)
        self.assertTrue(c.close())

    def test_passive_command_arguments_do_not_export_raw_private_output(self):
        c = self.custody()
        c.run([sys.executable, '-c', 'print("PRIVATE_CANARY")'])
        self.assertNotIn('PRIVATE_CANARY', json.dumps(c.records))
        self.assertIn(b'PRIVATE_CANARY', (self.work / '000.stdout').read_bytes())

    def test_cancellation_after_child_success_is_sticky_and_clean_stop_is_distinct(self):
        c = self.custody()
        c.run([sys.executable, '-c', 'pass'])
        self.assertTrue(c.close())
        self.assertFalse(c.aborted)
        c.expire()
        self.assertTrue(c.aborted)
        self.assertTrue(c.close())
        self.assertTrue(c.aborted)

    def test_pending_start_retains_custody_until_return_and_cannot_revive(self):
        import threading
        c = self.custody(seconds=.1)
        entered, release = threading.Event(), threading.Event()
        child = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(30)'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        errors = []
        def pending(*args, **kwargs):
            entered.set()
            release.wait(3)
            return child
        def launch():
            try:
                c.start(['owned-child'])
            except B.Refusal:
                errors.append('terminal')
        with patch.object(B.subprocess, 'Popen', side_effect=pending):
            thread = threading.Thread(target=launch)
            thread.start()
            self.assertTrue(entered.wait(1))
            c.timer.join(timeout=1)
            self.assertEqual(c.pending, 1)
            self.assertFalse(c.close())
            self.assertIn(c, B.LIVE)
            release.set()
            thread.join(timeout=2)
        child.wait(timeout=2)
        self.assertEqual(errors, ['terminal'])
        self.assertEqual(c.pending, 0)
        self.assertTrue(c.close())

    def test_parent_wait_does_not_prove_eof_while_owned_other_writer_holds_pipe(self):
        c = self.custody()
        readfd, writefd = os.pipe()
        holder = subprocess.Popen([sys.executable, '-c', 'import time;time.sleep(30)'], stdout=writefd, stderr=subprocess.DEVNULL)
        actual = subprocess.Popen
        def attached(argv, **kwargs):
            kwargs['stdout'] = writefd
            child = actual(argv, **kwargs)
            child.stdout = os.fdopen(readfd, 'rb')
            return child
        try:
            with patch.object(B.subprocess, 'Popen', side_effect=attached), self.assertRaises(B.Refusal):
                c.run([sys.executable, '-c', 'print("closed parent")'], seconds=.1)
            self.assertIsNotNone(c.children[0].poll())
            self.assertFalse(c.records[0]['joined'])
            self.assertFalse(c.close())
            self.assertIn(c, B.LIVE)
        finally:
            os.close(writefd)
            holder.kill()
            holder.wait(timeout=2)


class AuditTests(unittest.TestCase):
    def test_streamed_compressed_database_obeys_wire_expansion_size_and_digest(self):
        raw = b'XML fixture' * 100
        wire = gzip.compress(raw, mtime=0)
        sha = hashlib.sha256(raw).hexdigest()
        with patch.object(B, 'LIMIT', len(wire)), patch.object(B, 'DATABASE', len(raw)):
            self.assertEqual(B.database_artifact(wire, sha, len(raw))['bytes'], len(raw))
            for data, digest, size in ((wire, '0' * 64, len(raw)), (wire, sha, len(raw) - 1),
                                       (wire, sha, len(raw) + 1), (wire[:-1], sha, len(raw)),
                                       (wire + b'x', sha, len(raw))):
                with self.subTest(size=size), self.assertRaises(B.Refusal):
                    B.database_artifact(data, digest, size)

    def test_fresh_full_audit_status_database_and_summary_must_agree(self):
        database = b'<vuxml>independent fixture</vuxml>'
        sha = hashlib.sha256(database).hexdigest()
        clean = b'0 problem(s) in 0 installed package(s) found.\n'
        found = b'2 problem(s) in 1 installed package(s) found.\n'
        for report, status, final, passes in ((clean, 0, True, True), (found, 1, False, True),
                                               (clean.replace(b'installed ', b''), 0, True, True),
                                               (found.replace(b'installed ', b''), 1, False, True),
                                               (clean, 1, False, False), (found, 0, False, False),
                                               (b'fetch failed\n', 1, False, False),
                                               (clean + clean, 0, True, False)):
            class FixtureGuest(B.Guest):
                def command(self, script, **kwargs):
                    if script.startswith('gzip '):
                        return 0, gzip.compress(database, mtime=0), b''
                    self.script = script
                    return status, report + sha.encode() + b'\n' + str(len(database)).encode() + b'\n2026-10-13T00:00:00Z\n', b''
            guest = FixtureGuest(None, None)
            if passes:
                self.assertEqual(guest.audit(final)['clean'], status == 0)
                self.assertIn('test ! -e', guest.script)
            else:
                with self.assertRaises(B.Refusal):
                    guest.audit(final)

    def test_changed_audit_database_cannot_claim_recorded_hash(self):
        class FixtureGuest(B.Guest):
            def command(self, script, **kwargs):
                if script.startswith('gzip '):
                    return 0, gzip.compress(b'changed', mtime=0), b''
                return 0, b'0 problem(s) in 0 installed package(s) found.\n' + b'0' * 64 + b'\n7\n2026-10-13T00:00:00Z\n', b''
        with self.assertRaises(B.Refusal):
            FixtureGuest(None, None).audit(True)


class LibraryTrustTests(unittest.TestCase):
    def test_optional_removed_tool_directory_is_not_an_inventory_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            directory = root / 'library space'; directory.mkdir()
            missing = root / 'removed-libexec'
            script = B.residue_script((str(directory), str(missing)))
            result = subprocess.run(['sh', '-s'], input=script.encode(), capture_output=True, check=True)
            self.assertEqual(result.stdout, b'')
            (directory / 'python-residue').write_text('fixture')
            result = subprocess.run(['sh', '-s'], input=script.encode(), capture_output=True, check=True)
            self.assertIn(b'python-residue', result.stdout)
            missing.symlink_to(directory)
            self.assertNotEqual(subprocess.run(['sh', '-s'], input=script.encode(), capture_output=True).returncode, 0)
    def test_library_trace_must_resolve_every_fixed_binary(self):
        raw = b'/usr/local/bin/psql:\n\tlibpq.so.5 => /usr/local/lib/libpq.so.5 (0x123)\n'
        self.assertEqual(B.library_paths(raw, ['/usr/local/bin/psql']), ['/usr/local/lib/libpq.so.5'])
        for bad in (raw.replace(b'=> /usr/local/lib/libpq.so.5 (0x123)', b'=> not found'),
                    raw.replace(b'/usr/local/lib/libpq.so.5', b'/private/libpq.so.5'), raw + b'PRIVATE_CANARY\n', b''):
            with self.subTest(raw=bad), self.assertRaises(B.Refusal):
                B.library_paths(bad, ['/usr/local/bin/psql'])

    def test_native_kernel_vdso_mapping_is_separate_from_file_ownership(self):
        raw = b'/usr/local/bin/psql:\n\tlibpq.so.5 => /usr/local/lib/libpq.so.5 (0x123)\n\t[vdso] (0x456)\n'
        self.assertEqual(B.library_paths(raw, ['/usr/local/bin/psql']), ['/usr/local/lib/libpq.so.5'])
        for bad in (raw + b'\t[vdso] (0x789)\n', raw.replace(b'[vdso]', b'[unknown]'),
                    b'\t[vdso] (0x456)\n' + raw, raw + b'/usr/local/bin/psql:\n'):
            with self.subTest(raw=bad), self.assertRaises(B.Refusal):
                B.library_paths(bad, ['/usr/local/bin/psql'])

    def test_canonical_library_target_must_be_owned_by_protected_graph(self):
        packages = B.inventory(BEFORE, FORWARD, REVERSE)
        good = b'/lib/libc.so.7\t/lib/libc.so.7\t' + b'a' * 64 + b'\tFreeBSD-runtime-15.1\n'
        self.assertEqual(B.library_inventory(good, ['/lib/libc.so.7'], packages)['/lib/libc.so.7']['owner'], 'FreeBSD-runtime-15.1')
        for raw in (good + good, good.replace(b'FreeBSD-runtime-15.1', b'python312-3.12.14'),
                    good.replace(b'\t/lib/libc.so.7\t', b'\t/private/changed\t'), good.replace(b'a' * 64, b'not-a-hash')):
            with self.subTest(raw=raw), self.assertRaises(B.Refusal):
                B.library_inventory(raw, ['/lib/libc.so.7'], packages)

    def test_base_repository_requires_exact_authenticated_profile_and_unique_fields(self):
        config = (b'FreeBSD-base: {\n url: "pkg+https://pkg.FreeBSD.org/FreeBSD:15:amd64/base_release_1",\n'
                  b' enabled: yes,\n signature_type: "FINGERPRINTS",\n fingerprints: "/usr/share/keys/pkgbase-15"\n}\n')
        self.assertEqual(len(B.base_repository(config)), 64)
        for raw in (config + config, config.replace(b'FINGERPRINTS', b'NONE'), config.replace(b'enabled: yes', b'enabled: no'),
                    config.replace(b'https:', b'http:'), config.replace(b' fingerprints:', b' enabled: yes,\n fingerprints:')):
            with self.subTest(raw=raw), self.assertRaises(B.Refusal):
                B.base_repository(raw)


if __name__ == '__main__':
    unittest.main()

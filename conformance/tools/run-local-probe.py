#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Operator-only local integration; never invokes AWS or imports Core internals."""
import argparse
import json
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile

from operator_audit import audit_checks


def run(args):
    root = Path(__file__).resolve().parent.parent
    bundle = None
    bootstrap = None
    report = None
    with tempfile.TemporaryFile() as audit:
        server = subprocess.Popen([str(args.server.resolve())], stdout=subprocess.PIPE,
                                  stderr=audit, text=True)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(server.stdout, selectors.EVENT_READ)
                if not selector.select(timeout=15):
                    raise RuntimeError('developer server did not become ready')
            info = json.loads(server.stdout.readline())
            bundle = Path(info['bundle_path'])
            if args.diagnostics:
                # Secrets stay in memory solely to check the private audit capture.
                bootstrap = json.loads(bundle.read_text())
            probe_args = [str(root / 'bin/identity-probe'), '-bundle', str(bundle)]
            if args.roles:
                probe_args.append('-roles')
            elif args.iam:
                probe_args.append('-iam')
            if args.diagnostics:
                probe_args.append('-diagnostics')
            result = subprocess.run(probe_args, capture_output=True, text=True, timeout=120)
            report = json.loads(result.stdout)
            if result.returncode and report.get('passed'):
                raise RuntimeError('inconsistent SDK probe outcome')
        finally:
            if server.poll() is None:
                server.send_signal(signal.SIGTERM)
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise RuntimeError('developer shutdown deadline exceeded') from None
            finally:
                if server.stdout:
                    server.stdout.close()
            if server.returncode:
                raise RuntimeError('developer process failed')
            if bundle and bundle.parent.exists():
                raise RuntimeError('developer fixture cleanup failed')
        if args.diagnostics:
            audit.seek(0)
            redacted, complete = audit_checks(audit.read((16 << 20) + 1), bootstrap)
            for name, passed in (('operator-runtime-audit-redaction', redacted),
                                 ('operator-runtime-audit-attempt-result-pairs', complete)):
                report['cases'].append({'id': 'M1-AUDIT-001', 'name': name, 'passed': passed})
                report['passed'] = report['passed'] and passed
        # Publish only after process shutdown, fixture cleanup and audit checks.
        print(json.dumps(report))
        return 0 if report.get('passed') else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--server', required=True, type=Path, help='built aervium-dev executable')
    parser.add_argument('--roles', action='store_true', help='include IAM and role/session lifecycle probes')
    parser.add_argument('--iam', action='store_true', help='include IAM lifecycle assertions')
    parser.add_argument('--diagnostics', action='store_true', help='include operator health/counter/audit checks')
    try:
        return run(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.TimeoutExpired):
        # Never print subprocess errors, private audit records or bundle contents.
        print('Local operator probe failed; inspect the redacted case report.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

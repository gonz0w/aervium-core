#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Manual M1 public CLI/SDK workflows inside the qualified offline lab."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result

vm = module('workflow_vm', ROOT / 'tools/cli-vm.py')
guest = module('workflow_guest', ROOT / 'tools/cli-guest.py')
sdk = module('sdk_versions', ROOT / 'tools/sdk_versions.py')


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError('invalid timestamp')
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.utcoffset() is None or result.utcoffset().total_seconds() != 0:
        raise ValueError('non-UTC timestamp')
    return result.timestamp()


def policy(action, resource='*'):
    return json.dumps({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': action, 'Resource': resource}]})


def trust(principal):
    return json.dumps({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': 'sts:AssumeRole', 'Principal': {'AWS': principal}}]})


class Client:
    def __init__(self, kind, call, ca, account, bootstrap, prefix, cases):
        self.kind, self.call, self.ca, self.account = kind, call, ca, account
        self.bootstrap, self.prefix, self.cases = bootstrap, prefix, cases
        self.users, self.roles = [], []
        self.sessions = []

    def check(self, workflow, name, condition):
        self.cases.append({'id': 'M1-CLIENT-' + workflow, 'client': self.kind, 'name': name, 'passed': bool(condition)})
        if not condition:
            print('Failed check: ' + self.kind + ' M1-CLIENT-' + workflow + ' ' + name, file=sys.stderr, flush=True)
            raise RuntimeError('workflow assertion failed')

    def request(self, operation, parameters=None, credentials=None, code=''):
        request = {'operation': operation, 'parameters': parameters or {}, 'ca': self.ca,
                   'credentials': credentials or self.bootstrap}
        # Host validates the same exact command surface before either client executes.
        guest.workflow_arguments(request, Path('/private/ca.pem'))
        try:
            response = self.call(request)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
            print('Client command failed: ' + self.kind + ' ' + operation, file=sys.stderr, flush=True)
            raise RuntimeError('private client command failed') from None
        expected = {'result', 'code'} | ({'status'} if self.kind == 'sdk' else set())
        if not isinstance(response, dict) or set(response) != expected or not isinstance(response['result'], dict) or response['code'] != code:
            print('Unexpected receipt: ' + self.kind + ' ' + operation, file=sys.stderr, flush=True)
            raise RuntimeError('unexpected client receipt')
        if self.kind == 'sdk' and (type(response['status']) is not int or response['status'] != ({'AccessDenied': 403, 'UnrecognizedClientException': 403, 'ExpiredTokenException': 403, 'NoSuchEntity': 404}.get(code, 0))):
            raise RuntimeError('unexpected SDK status')
        return response['result']

    def identity(self, workflow, label, credentials, arn, user_id):
        result = self.request('GetCallerIdentity', credentials=credentials)
        self.check(workflow, label, result.get('Account') == self.account and result.get('Arn') == arn and result.get('UserId') == user_id)

    def new_user(self, workflow, suffix):
        name = self.prefix + suffix
        self.users.append(name)  # Cleanup also covers lost/ambiguous creation responses.
        result = self.request('CreateUser', {'UserName': name})['User']
        arn = 'arn:aws:iam::' + self.account + ':user/' + name
        self.check(workflow, suffix + '-user-fields', result.get('UserName') == name and result.get('Path') == '/' and result.get('Arn') == arn and isinstance(result.get('UserId'), str) and len(result['UserId']) >= 8 and abs(timestamp(result['CreateDate']) - time.time()) < 60)
        return name, result['UserId'], arn

    def new_key(self, workflow, label, name):
        result = self.request('CreateAccessKey', {'UserName': name})['AccessKey']
        key, secret = result.get('AccessKeyId'), result.get('SecretAccessKey')
        self.check(workflow, label, result.get('UserName') == name and result.get('Status') == 'Active' and isinstance(key, str) and re.fullmatch('[A-Z0-9]{20}', key) is not None and isinstance(secret, str) and len(secret) >= 32 and abs(timestamp(result['CreateDate']) - time.time()) < 60)
        return {'key': key, 'secret': secret, 'token': ''}

    def workflow_a(self):
        w = '001'
        name, identity, arn = self.new_user(w, 'a')
        self.request('PutUserPolicy', {'UserName': name, 'PolicyName': 'read', 'PolicyDocument': policy('iam:GetUser', arn)})
        first = self.new_key(w, 'first-key-fields', name)
        self.identity(w, 'first-key-identity', first, arn, identity)
        result = self.request('GetUser', {'UserName': name}, first)['User']
        self.check(w, 'allowed-read', result['UserId'] == identity and result['Arn'] == arn and result['UserName'] == name)
        self.users.append(self.prefix + 'denied')
        self.request('CreateUser', {'UserName': self.prefix + 'denied'}, first, 'AccessDenied')
        self.check(w, 'denied-mutation', True)
        second = self.new_key(w, 'rotation-key-fields', name)
        self.check(w, 'distinct-rotation-secret', second['key'] != first['key'] and second['secret'] != first['secret'])
        self.request('UpdateAccessKey', {'UserName': name, 'AccessKeyId': first['key'], 'Status': 'Inactive'})
        keys = self.request('ListAccessKeys', {'UserName': name})
        metadata = keys['AccessKeyMetadata']
        self.check(w, 'rotation-status-and-nondisclosure', keys.get('IsTruncated') is False and len(metadata) == 2 and {item['AccessKeyId']: item['Status'] for item in metadata} == {first['key']: 'Inactive', second['key']: 'Active'} and all(item.get('UserName') == name and 'SecretAccessKey' not in item for item in metadata))
        self.request('GetCallerIdentity', credentials=first, code='UnrecognizedClientException')
        self.check(w, 'inactive-key-rejected', True)
        self.identity(w, 'rotation-identity', second, arn, identity)
        result = self.request('GetUser', {'UserName': name}, second)['User']
        self.check(w, 'rotation-allowed-read', result['UserId'] == identity and result['Arn'] == arn)
        self.cleanup_user(name)
        self.request('GetUser', {'UserName': name}, code='NoSuchEntity')
        self.request('GetCallerIdentity', credentials=second, code='UnrecognizedClientException')
        self.check(w, 'public-cleanup-and-key-revocation', True)

    def workflow_b(self):
        w = '002'
        name, _, arn = self.new_user(w, 'b')
        key = self.new_key(w, 'issuer-key-fields', name)
        role_name = self.prefix + 'role'
        role_arn = 'arn:aws:iam::' + self.account + ':role/' + role_name
        self.roles.append(role_name)
        role = self.request('CreateRole', {'RoleName': role_name, 'AssumeRolePolicyDocument': trust(arn)})['Role']
        self.check(w, 'role-fields', role.get('RoleName') == role_name and role.get('Arn') == role_arn and role.get('Path') == '/' and isinstance(role.get('RoleId'), str) and len(role['RoleId']) >= 8 and abs(timestamp(role['CreateDate']) - time.time()) < 60)
        self.request('PutRolePolicy', {'RoleName': role_name, 'PolicyName': 'read', 'PolicyDocument': policy('iam:GetUser', arn)})
        self.request('PutUserPolicy', {'UserName': name, 'PolicyName': 'assume', 'PolicyDocument': policy('sts:AssumeRole', role_arn)})
        for path in ('user', 'account'):
            if path == 'account':
                self.request('UpdateAssumeRolePolicy', {'RoleName': role_name, 'PolicyDocument': trust('arn:aws:iam::' + self.account + ':root')})
            before = time.time()
            monotonic_before = time.monotonic()
            output = self.request('AssumeRole', {'RoleArn': role_arn, 'RoleSessionName': path, 'DurationSeconds': 900}, key)
            issued = output['Credentials']
            expiration = timestamp(issued['Expiration'])
            credentials = {'key': issued['AccessKeyId'], 'secret': issued['SecretAccessKey'], 'token': issued['SessionToken']}
            session_arn = 'arn:aws:sts::' + self.account + ':assumed-role/' + role_name + '/' + path
            session_id = role['RoleId'] + ':' + path
            self.check(w, path + '-session-fields', re.fullmatch('[A-Z0-9]{20}', credentials['key']) is not None and len(credentials['secret']) >= 32 and len(credentials['token']) >= 32 and before + 899 <= expiration <= time.time() + 901 and output['AssumedRoleUser'].get('Arn') == session_arn and output['AssumedRoleUser'].get('AssumedRoleId') == session_id)
            self.identity(w, path + '-session-identity', credentials, session_arn, session_id)
            user = self.request('GetUser', {'UserName': name}, credentials)['User']
            self.check(w, path + '-session-allowed-read', user['Arn'] == arn and user['UserName'] == name)
            if self.prefix + 'denied' not in self.users:
                self.users.append(self.prefix + 'denied')
            self.request('CreateUser', {'UserName': self.prefix + 'denied'}, credentials, 'AccessDenied')
            self.check(w, path + '-session-denied-mutation', True)
            self.sessions.append({'credentials': credentials, 'expiration': expiration, 'issued_before': before,
                                  'monotonic_before': monotonic_before, 'path': path})
        a, b = self.sessions
        self.check(w, 'distinct-trust-path-sessions', all(a['credentials'][field] != b['credentials'][field] for field in ('key', 'secret', 'token')))

    def expiry(self, observations):
        # No additional issuance: Core can sweep expired records on a later AssumeRole.
        for session in self.sessions:
            wall, monotonic = time.time(), time.monotonic()
            self.check('002', session['path'] + '-real-expiry-clock', wall > session['expiration'] and monotonic - session['monotonic_before'] >= 900 and abs((wall - session['issued_before']) - (monotonic - session['monotonic_before'])) < 3)
            self.request('GetCallerIdentity', credentials=session['credentials'], code='ExpiredTokenException')
            self.request('GetUser', {'UserName': self.prefix + 'b'}, session['credentials'], 'ExpiredTokenException')
            self.check('002', session['path'] + '-real-expiry-rejected', True)
            observations.append({'client': self.kind, 'trust': session['path'], 'duration_seconds': 900,
                                 'issued_before_utc': datetime.fromtimestamp(session['issued_before'], timezone.utc).isoformat(),
                                 'expiration_utc': datetime.fromtimestamp(session['expiration'], timezone.utc).isoformat(),
                                 'observed_utc': datetime.fromtimestamp(wall, timezone.utc).isoformat(),
                                 'elapsed_monotonic_seconds': round(monotonic - session['monotonic_before'], 3),
                                 'identity_error': 'ExpiredTokenException', 'read_error': 'ExpiredTokenException'})

    def cleanup_user(self, name):
        # Only run-prefixed owned resources, via public APIs, using bootstrap credentials.
        policies = self.request('ListUserPolicies', {'UserName': name})
        if policies.get('IsTruncated') is not False:
            raise RuntimeError('unexpected cleanup pagination')
        for policy_name in policies.get('PolicyNames', []):
            self.request('DeleteUserPolicy', {'UserName': name, 'PolicyName': policy_name})
        keys = self.request('ListAccessKeys', {'UserName': name})
        if keys.get('IsTruncated') is not False:
            raise RuntimeError('unexpected cleanup pagination')
        for key in keys.get('AccessKeyMetadata', []):
            self.request('DeleteAccessKey', {'UserName': name, 'AccessKeyId': key['AccessKeyId']})
        self.request('DeleteUser', {'UserName': name})

    def cleanup(self):
        clean = True
        for role in self.roles:
            try:
                policies = self.request('ListRolePolicies', {'RoleName': role})
                if policies.get('IsTruncated') is not False:
                    raise RuntimeError('unexpected cleanup pagination')
                for name in policies.get('PolicyNames', []):
                    self.request('DeleteRolePolicy', {'RoleName': role, 'PolicyName': name})
                self.request('DeleteRole', {'RoleName': role})
                self.request('GetRole', {'RoleName': role}, code='NoSuchEntity')
            except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
                clean = False
        for name in self.users:
            try:
                # Workflow A was already removed; treat only modeled absence as clean.
                response = self.call({'operation': 'GetUser', 'parameters': {'UserName': name}, 'credentials': self.bootstrap, 'ca': self.ca})
                if response.get('code') == 'NoSuchEntity':
                    continue
                if response.get('code') != '' or not isinstance(response.get('result', {}).get('User'), dict):
                    raise RuntimeError('cleanup read failed')
                self.cleanup_user(name)
                self.request('GetUser', {'UserName': name}, code='NoSuchEntity')
            except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
                clean = False
        self.cases.append({'id': 'M1-CLIENT-002', 'client': self.kind, 'name': 'public-resource-cleanup', 'passed': clean})
        return clean


def execute(args, report, run, port, deadline):
    server = tunnel = None
    bundle_path = None
    clients = []
    with tempfile.TemporaryFile() as audit:
        try:
            server = subprocess.Popen([str(args.server.resolve()), '-iam-listen', '127.0.0.1:19443', '-sts-listen', '127.0.0.1:19444'],
                                      stdout=subprocess.PIPE, stderr=audit, env={'PATH': os.environ['PATH'], 'LANG': 'C', 'LC_ALL': 'C'})
            with selectors.DefaultSelector() as selector:
                selector.register(server.stdout, selectors.EVENT_READ)
                if not selector.select(timeout=15):
                    raise RuntimeError('fixture readiness deadline')
            line = server.stdout.readline(65537)
            if len(line) > 65536:
                raise RuntimeError('fixture readiness output limit')
            bundle_path = Path(json.loads(line)['bundle_path'])
            if bundle_path.is_symlink() or bundle_path.parent.is_symlink() or bundle_path.stat().st_mode & 0o777 != 0o600 or bundle_path.parent.stat().st_mode & 0o777 != 0o700 or bundle_path.stat().st_uid != os.getuid():
                raise RuntimeError('unsafe fixture bundle')
            bundle = json.loads(bundle_path.read_bytes())
            if bundle['schema_version'] != 1 or bundle['region'] != 'us-east-1' or bundle['iam_endpoint'] != 'https://127.0.0.1:19443' or bundle['sts_endpoint'] != 'https://127.0.0.1:19444':
                raise RuntimeError('wrong fixture topology')
            ca_path = Path(bundle['ca_file'])
            if ca_path.parent != bundle_path.parent or ca_path.is_symlink() or ca_path.stat().st_mode & 0o777 != 0o600:
                raise RuntimeError('unsafe fixture CA')
            ca = ca_path.read_text()
            bootstrap = {'key': bundle['access_key_id'], 'secret': bundle['secret_access_key'], 'token': ''}
            forward = ['-o', 'ExitOnForwardFailure=yes', '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=2', '-N']
            for p in (19443, 19444):
                forward += ['-R', '127.0.0.1:' + str(p) + ':127.0.0.1:' + str(p)]
            tunnel = subprocess.Popen(vm.ssh_args(run, port) + forward + ['bsdmgmt@127.0.0.1'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1)
            if tunnel.poll() is not None:
                raise RuntimeError('fixture forwards failed')

            def cli_call(request):
                rc, output, _ = guest.bounded(vm.ssh_args(run, port) + ['bsdmgmt@127.0.0.1', 'sudo -u bsdcli /usr/bin/python3 /usr/local/lib/bsdcli-guest.py --workflow'],
                    {'PATH': os.environ['PATH'], 'LANG': 'C', 'LC_ALL': 'C'}, ROOT,
                    data=json.dumps(request).encode(), timeout=75, max_timeout=75)
                receipt = json.loads(output)
                if rc:
                    category = receipt.get('failure_kind')
                    if category in ('client-command', 'client-options', 'client-input', 'client-tls', 'client-connect', 'ValueError', 'KeyError', 'TypeError', 'JSONDecodeError'):
                        print('Guest failure category: ' + category, file=sys.stderr, flush=True)
                    diagnostic = receipt.get('diagnostic')
                    if isinstance(diagnostic, dict) and set(diagnostic) == {'modeled_code', 'prefix_nonwhitespace', 'pattern_search_matches', 'exit_status', 'stdout_present', 'stderr_lines', 'api_prefix', 'expected_operation', 'retry_count'} and diagnostic.get('modeled_code') in ('AccessDenied', 'NoSuchEntity', 'UnrecognizedClientException', 'ExpiredTokenException', 'numeric', 'other') and all(type(v) in (int, bool, type(None)) for k, v in diagnostic.items() if k != 'modeled_code'):
                        print('CLI error shape: ' + json.dumps(diagnostic, sort_keys=True), file=sys.stderr, flush=True)
                    raise RuntimeError('private CLI command failed')
                return receipt

            def sdk_call(request):
                return json.loads(vm.checked([str(args.sdk.resolve())], data=json.dumps(request).encode()))

            prefix = 'm1wf-' + uuid.uuid4().hex[:12] + '-'
            for kind, call in [('cli', cli_call), ('sdk', sdk_call)]:
                client = Client(kind, call, ca, bundle['account'], bootstrap, prefix + kind + '-', report['cases'])
                clients.append(client)
                client.identity('001', 'bootstrap-positive-control', bootstrap, bundle['arn'], bundle['user_id'])
                print('Executing ' + kind + ' workflow A.', file=sys.stderr, flush=True)
                client.workflow_a()
                print('Executing ' + kind + ' workflow B.', file=sys.stderr, flush=True)
                client.workflow_b()
            expiry = max(s['expiration'] for c in clients for s in c.sessions) + 2
            if expiry - time.time() > 910 or time.monotonic() + expiry - time.time() + 120 > deadline:
                raise RuntimeError('expiry exceeds bounded run')
            print('Both workflows established; observing the real 900-second session lifetime.', file=sys.stderr, flush=True)
            next_notice = time.monotonic() + 50
            while time.time() < expiry:
                if server.poll() is not None or tunnel.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError('fixture lost during expiry wait')
                time.sleep(min(1, max(.001, expiry - time.time())))
                if time.monotonic() >= next_notice:
                    print('Expiry observation pending; about ' + str(max(0, int(expiry - time.time()))) + ' seconds remain.', file=sys.stderr, flush=True)
                    next_notice = time.monotonic() + 50
            for client in clients:
                client.expiry(report['expiry_observations'])
        finally:
            try:
                public_clean = all([client.cleanup() for client in clients]) and len(clients) == 2
                report['cases'].append({'id': 'M1-CLIENT-002', 'client': 'operator', 'name': 'all-public-cleanup', 'passed': public_clean})
                if public_clean:
                    try:
                        c = clients[-1]
                        users, roles = c.request('ListUsers'), c.request('ListRoles')
                        keys = c.request('ListAccessKeys', {'UserName': 'bootstrap'})
                        c.check('002', 'only-bootstrap-remains', users.get('IsTruncated') is False and len(users['Users']) == 1 and users['Users'][0]['UserId'] == bundle['user_id'] and roles.get('IsTruncated') is False and roles['Roles'] == [] and keys.get('IsTruncated') is False and len(keys['AccessKeyMetadata']) == 1 and keys['AccessKeyMetadata'][0]['AccessKeyId'] == bootstrap['key'] and keys['AccessKeyMetadata'][0]['Status'] == 'Active')
                    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
                        report['cases'].append({'id': 'M1-CLIENT-002', 'client': 'operator', 'name': 'only-bootstrap-remains', 'passed': False})
            finally:
                forward_clean = vm.cleanup((tunnel,), [])
                if server is not None:
                    server.send_signal(signal.SIGTERM) if server.poll() is None else None
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=5)
                    server.stdout.close()
                report['cases'].append({'id': 'M1-CLIENT-002', 'client': 'operator', 'name': 'fixture-and-forward-cleanup', 'passed': forward_clean and server is not None and server.returncode == 0 and bundle_path is not None and not bundle_path.parent.exists()})



def client_sdk_versions(binary):
    info = json.loads(vm.checked(['sh', 'tools/go.sh', 'version', '-m', '-json', str(binary.resolve())]))
    if info['Path'] != 'github.com/gonz0w/aervium-conformance/cmd/client-workflow':
        raise ValueError('unexpected SDK client')
    return sdk.pinned_label(sdk.CLIENT_MODULES, info)


def run(args):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    sdk_hash = vm.digest(args.sdk)
    report = {'schema': 'm1-client-workflows-v1', 'passed': False, 'cases': [], 'expiry_observations': [],
              'cli_version': '2.37.7', 'sdk_versions': client_sdk_versions(args.sdk),
              'server_sha256': vm.digest(args.server), 'sdk_binary_sha256': sdk_hash,
              'workflow_source_sha256': vm.digest(Path(__file__)), 'scope': 'local developer fixture; no AWS reference calls'}
    def interrupt(_signum, _frame):
        raise InterruptedError('workflow interrupted')
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGALRM, interrupt)
    signal.alarm(1800)
    try:
        qualification = vm.qualify(args, lambda run, port, deadline: execute(args, report, run, port, deadline))
        if vm.digest(args.sdk) != sdk_hash:
            raise ValueError('SDK client changed during qualification')
        report['qualification'] = qualification
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        report['failure_kind'] = type(error).__name__
    finally:
        signal.alarm(0)
    report['passed'] = report.get('qualification', {}).get('passed', False) and len(report['expiry_observations']) == 4 and bool(report['cases']) and all(c['passed'] for c in report['cases'])
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--image-dir', required=True, type=Path)
    parser.add_argument('--artifact-dir', required=True, type=Path)
    parser.add_argument('--server', required=True, type=Path)
    parser.add_argument('--sdk', type=Path, default=ROOT / 'bin/client-workflow')
    try:
        report = run(parser.parse_args())
        print(json.dumps(report, indent=2))
        return 0 if report['passed'] else 1
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, KeyboardInterrupt, subprocess.SubprocessError):
        print('Client workflows failed; no acceptance result. Private lab teardown attempted.', file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())

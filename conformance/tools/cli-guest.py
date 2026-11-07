#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Private offline CLI command boundary; imports no AWS modules."""
import errno
import hashlib
import json
import os
from pathlib import Path
import resource
import re
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

PORTS = (19443, 19444)
CLI = Path('/opt/bsdcli/aws/dist/aws')
CLI_SHA256 = 'cbfe7108631a8b59b00592d9b29aa89975f6cb06237eebcad4ace69fcfb921ca'
CAP = 1 << 20
SYNTHETIC_KEY = 'TESTKEY00000000000001'
SYNTHETIC_SECRET = 'synthetic-fixture-secret'


class CleanupDebt(RuntimeError):
    def __init__(self, failures):
        self.primary_kind = type(sys.exc_info()[1]).__name__ if sys.exc_info()[1] else None
        self.failures = failures
        super().__init__('launcher group cleanup unverified: ' + ', '.join(failures))


def leader_exited(process):
    """Observe the fresh child without consuming its leader reservation."""
    return bool(os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT))


def retire_group(process, deadline):
    """Final signal before the sole wait; subsequent group checks are read-only.

    This owns the launcher group only. A detached fixture requires its own finite
    lease/containment; group absence must never be called detached absence.
    """
    failures = []
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError:
        # macOS denies signals to zombie-only groups. A later read-only group
        # observation must still establish that no member is executing.
        pass
    except BaseException as error:
        failures.append(type(error).__name__)
    try:
        process.wait(timeout=max(.001, deadline - time.monotonic()))
    except BaseException as error:
        failures.append('sole wait: ' + type(error).__name__)
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('group observation deadline')
            rows = subprocess.check_output(['/bin/ps', '-ax', '-o', 'pgid=', '-o', 'stat='],
                                           text=True, timeout=min(.5, remaining))
            fields = [row.split() for row in rows.splitlines() if row.strip()]
            if not fields or any(len(row) != 2 for row in fields):
                raise ValueError('incomplete group observation')
            members = [(int(row[0]), row[1]) for row in fields]
            active = any(group == process.pid and not state.startswith('Z') for group, state in members)
            if not active:
                break
            time.sleep(min(.01, max(0, deadline - time.monotonic())))
    except BaseException as error:
        failures.append('group observation: ' + type(error).__name__)
    if failures:
        raise CleanupDebt(failures)


def bounded(argv, env, cwd, timeout=60, cap=CAP, data=None, max_timeout=60):
    """Independent wall clock/output limit, including inherited child pipes."""
    if not 0 < timeout <= max_timeout <= 300 or not 0 < cap <= CAP:
        raise ValueError('invalid command limits')
    if data is not None and (not isinstance(data, bytes) or len(data) > 65536):
        raise ValueError('invalid command limits')
    deadline = time.monotonic() + timeout
    buffers = [bytearray(), bytearray()]
    source = tempfile.TemporaryFile() if data is not None else None
    if source:
        source.write(data)
        source.seek(0)
    try:
        process = subprocess.Popen(argv, env=env, cwd=cwd, stdin=source or subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True)
    except BaseException:
        if source:
            source.close()
        raise
    reserved = True
    try:
        with selectors.DefaultSelector() as selector:
            for index, stream in enumerate((process.stdout, process.stderr)):
                selector.register(stream, selectors.EVENT_READ, index)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('command deadline')
                for key, _ in selector.select(min(remaining, .1)):
                    data = os.read(key.fileobj.fileno(), 65536)
                    if not data:
                        selector.unregister(key.fileobj)
                    else:
                        buffers[key.data].extend(data)
                        if sum(map(len, buffers)) > cap:
                            raise ValueError('command output limit')
            while not leader_exited(process):
                if time.monotonic() >= deadline:
                    raise TimeoutError('command deadline')
                time.sleep(.01)
    except ChildProcessError:
        # No signal authority can be recovered after an external/lost wait.
        reserved = False
        raise CleanupDebt(['leader reservation lost; no signal or second wait'])
    finally:
        try:
            if reserved:
                retire_group(process, time.monotonic() + 5)
        finally:
            # Pipe/source closure is independent of signal/wait/observer errors.
            for stream in (process.stdout, process.stderr):
                stream.close()
            if source:
                source.close()
    return process.returncode, bytes(buffers[0]), bytes(buffers[1])


def environment(home, key, secret, token=''):
    if not isinstance(key, str) or not isinstance(secret, str) or not key or not secret:
        raise ValueError('invalid credentials')
    if any('\x00' in value for value in (key, secret, token)):
        raise ValueError('invalid credentials')
    result = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
              'HOME': str(home), 'AWS_CONFIG_FILE': str(home / 'config'),
              'AWS_SHARED_CREDENTIALS_FILE': str(home / 'credentials'),
              'AWS_ACCESS_KEY_ID': key, 'AWS_SECRET_ACCESS_KEY': secret,
              'AWS_EC2_METADATA_DISABLED': 'true', 'AWS_PAGER': '',
              'AWS_CLI_AUTO_PROMPT': 'off', 'AWS_MAX_ATTEMPTS': '1',
              'AWS_RETRY_MODE': 'standard', 'AWS_CLI_ERROR_FORMAT': 'legacy', 'AWS_DEFAULT_REGION': 'us-east-1',
              'AWS_REGION': 'us-east-1', 'TMPDIR': str(home)}
    if token:
        result['AWS_SESSION_TOKEN'] = token
    return result


def arguments(port, ca):
    if port not in PORTS:
        raise ValueError('non-allowlisted endpoint')
    return [str(CLI), '--endpoint-url', 'https://127.0.0.1:' + str(port),
            '--region', 'us-east-1', '--ca-bundle', str(ca), '--output', 'json',
            '--no-cli-pager', '--no-cli-auto-prompt', '--cli-connect-timeout', '5',
            '--cli-read-timeout', '5', 'sts', 'get-caller-identity']


# Fixed public API workflow surface; no arbitrary command, flag, endpoint or file input.
OPERATIONS = {
    'GetCallerIdentity': ('sts', 'get-caller-identity', set()),
    'AssumeRole': ('sts', 'assume-role', {'RoleArn', 'RoleSessionName', 'DurationSeconds'}),
    'CreateUser': ('iam', 'create-user', {'UserName'}),
    'GetUser': ('iam', 'get-user', {'UserName'}),
    'ListUsers': ('iam', 'list-users', set()),
    'DeleteUser': ('iam', 'delete-user', {'UserName'}),
    'PutUserPolicy': ('iam', 'put-user-policy', {'UserName', 'PolicyName', 'PolicyDocument'}),
    'DeleteUserPolicy': ('iam', 'delete-user-policy', {'UserName', 'PolicyName'}),
    'ListUserPolicies': ('iam', 'list-user-policies', {'UserName'}),
    'CreateAccessKey': ('iam', 'create-access-key', {'UserName'}),
    'ListAccessKeys': ('iam', 'list-access-keys', {'UserName'}),
    'UpdateAccessKey': ('iam', 'update-access-key', {'UserName', 'AccessKeyId', 'Status'}),
    'DeleteAccessKey': ('iam', 'delete-access-key', {'UserName', 'AccessKeyId'}),
    'CreateRole': ('iam', 'create-role', {'RoleName', 'AssumeRolePolicyDocument'}),
    'GetRole': ('iam', 'get-role', {'RoleName'}),
    'ListRoles': ('iam', 'list-roles', set()),
    'UpdateAssumeRolePolicy': ('iam', 'update-assume-role-policy', {'RoleName', 'PolicyDocument'}),
    'PutRolePolicy': ('iam', 'put-role-policy', {'RoleName', 'PolicyName', 'PolicyDocument'}),
    'ListRolePolicies': ('iam', 'list-role-policies', {'RoleName'}),
    'DeleteRolePolicy': ('iam', 'delete-role-policy', {'RoleName', 'PolicyName'}),
    'DeleteRole': ('iam', 'delete-role', {'RoleName'}),
}


def workflow_arguments(request, ca):
    if set(request) != {'operation', 'parameters', 'credentials', 'ca'}:
        raise ValueError('invalid workflow request')
    operation = request['operation']
    if operation not in OPERATIONS:
        raise ValueError('unsupported workflow operation')
    service, name, fields = OPERATIONS[operation]
    params = request['parameters']
    if not isinstance(params, dict) or set(params) != fields:
        raise ValueError('invalid workflow parameters')
    for field, value in params.items():
        if field == 'DurationSeconds':
            if type(value) is not int or value != 900:
                raise ValueError('invalid workflow duration')
        elif not isinstance(value, str) or not value or len(value) > 16384 or '\x00' in value:
            raise ValueError('invalid workflow parameter')
        if field.endswith('Document'):
            if not isinstance(json.loads(value), dict):
                raise ValueError('invalid policy document')
        elif isinstance(value, str) and (value.startswith('-') or value.startswith(('file:', 'http:', 'https:'))):
            raise ValueError('indirect workflow input')
    creds = request['credentials']
    if not isinstance(creds, dict) or set(creds) != {'key', 'secret', 'token'} or any(
            not isinstance(v, str) or len(v) > 16384 or '\x00' in v for v in creds.values()) or not creds['key'] or not creds['secret']:
        raise ValueError('invalid workflow credentials')
    if not isinstance(request['ca'], str) or not 0 < len(request['ca']) <= 16384:
        raise ValueError('invalid workflow CA')
    argv = arguments(19443 if service == 'iam' else 19444, ca)[:-2]
    # JSON input prevents policy/name strings from becoming options or file references.
    return argv + [service, name, '--no-paginate', '--cli-input-json', json.dumps(params)]


def workflow(request):
    if os.getuid() != 1001 or os.geteuid() != 1001 or hashlib.sha256(CLI.read_bytes()).hexdigest() != CLI_SHA256:
        raise ValueError('invalid workflow boundary')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with tempfile.TemporaryDirectory(prefix='workflow-', dir='/home/bsdcli') as tmp:
        home = Path(tmp)
        argv = workflow_arguments(request, home / 'ca.pem')
        for name, content in [('config', ''), ('credentials', ''), ('ca.pem', request['ca'])]:
            (home / name).write_text(content)
            (home / name).chmod(0o600)
        creds = request['credentials']
        rc, out, err = bounded(argv, environment(home, creds['key'], creds['secret'], creds['token']), home)
        if rc == 0:
            return {'result': json.loads(out) if out.strip() else {}, 'code': ''}
        # Publish no raw stderr or server messages. Transport/client failures cannot pass API denials.
        match = re.fullmatch(rb'\s*aws: \[ERROR\]: An error occurred \(([A-Za-z][A-Za-z0-9]+)\) when calling the ' + request['operation'].encode() + rb' operation(?: \(reached max retries: 0\))?: [^\r\n]*\s*', err)
        if out or not match:
            category = 'client-command'
            for marker, label in ((b'Unknown options', 'client-options'), (b'Parameter validation failed', 'client-input'),
                                  (b'SSL validation failed', 'client-tls'), (b'Could not connect', 'client-connect')):
                if marker in err:
                    category = label
            retry = re.search(rb'reached max retries: ([0-9]{1,3})', err)
            error_code = re.search(rb'An error occurred \(([^)]{0,128})\)', err)
            code = error_code.group(1) if error_code else b''
            codes = (b'AccessDenied', b'NoSuchEntity', b'UnrecognizedClientException', b'ExpiredTokenException')
            details = {'modeled_code': code.decode() if code in codes else 'numeric' if code.isdigit() else 'other',
                       'prefix_nonwhitespace': bool(err[:err.find(b'An error occurred (')].strip()),
                       'pattern_search_matches': bool(re.search(rb'An error occurred \(([A-Za-z][A-Za-z0-9]+)\) when calling the ' + request['operation'].encode() + rb' operation(?: \(reached max retries: 0\))?: [^\r\n]*', err)),
                       'exit_status': rc, 'stdout_present': bool(out), 'stderr_lines': len(err.splitlines()),
                       'api_prefix': b'An error occurred (' in err, 'expected_operation': b'when calling the ' + request['operation'].encode() + b' operation' in err,
                       'retry_count': int(retry.group(1)) if retry else None}
            error = RuntimeError(category)
            error.diagnostic = details
            raise error
        return {'result': {}, 'code': match.group(1).decode()}


def denied(address, kind=socket.SOCK_STREAM):
    family = socket.AF_INET6 if ':' in address[0] else socket.AF_INET
    with socket.socket(family, kind) as sock:
        sock.settimeout(2)
        try:
            if kind == socket.SOCK_DGRAM:
                sock.sendto(b'qualification', address)
            else:
                sock.connect(address)
        except OSError as error:
            return error.errno in (errno.EPERM, errno.EACCES, errno.EHOSTUNREACH, errno.ENETUNREACH)
    return False


def network_checks():
    # A real forbidden listener distinguishes policy denial from a closed port.
    accepted = []
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 19445))
        listener.listen()
        listener.settimeout(.2)
        stop = threading.Event()

        def receive():
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                    accepted.append(True)
                    conn.close()
                except socket.timeout:
                    pass

        worker = threading.Thread(target=receive)
        worker.start()
        try:
            cases = {'deny-other-loopback-listener': denied(('127.0.0.1', 19445)),
                     'deny-host-gateway': denied(('10.0.2.2', 22)),
                     'deny-dns-tcp': denied(('10.0.2.3', 53)),
                     'deny-dns-udp': denied(('10.0.2.3', 53), socket.SOCK_DGRAM),
                     'deny-metadata': denied(('169.254.169.254', 80)),
                     'deny-external': denied(('192.0.2.1', 443)),
                     'deny-ipv6-loopback': denied(('::1', 19445))}
        finally:
            stop.set()
            worker.join(timeout=2)
        cases['forbidden-listener-uncontacted'] = not accepted and not worker.is_alive()
    return cases


def limit_checks(env, home):
    cases = {}
    try:
        bounded(['/usr/bin/python3', '-c', 'import signal; signal.alarm(2)\nwhile True: pass'], env, home, timeout=.2)
        cases['wall-clock-kill'] = False
    except TimeoutError:
        cases['wall-clock-kill'] = True
    try:
        bounded(['/usr/bin/python3', '-c', "import os; os.write(1,b'x'*32768)"], env, home, cap=1024)
        cases['output-overflow-kill'] = False
    except ValueError:
        cases['output-overflow-kill'] = True
    pid_file = home / 'child.pid'
    code = "import subprocess,time,pathlib; p=subprocess.Popen(['/usr/bin/python3','-c','import time; time.sleep(30)']); pathlib.Path('child.pid').write_text(str(p.pid)); time.sleep(30)"
    try:
        bounded(['/usr/bin/python3', '-c', code], env, home, timeout=3)
        cases['descendant-kill'] = False
    except TimeoutError:
        if pid_file.exists():
            stat = Path('/proc') / pid_file.read_text() / 'stat'
            time.sleep(.1)
            cases['descendant-kill'] = not stat.exists() or stat.read_text().split()[2] == 'Z'
        else:
            cases['descendant-kill'] = False
    cases['core-dumps-disabled'] = resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    return cases


def qualify(ca_text, wrong_ca_text):
    if os.getuid() != 1001 or os.geteuid() != 1001:
        raise ValueError('wrong guest user')
    if hashlib.sha256(CLI.read_bytes()).hexdigest() != CLI_SHA256:
        raise ValueError('wrong CLI artifact')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    cases = network_checks()
    cases['staging-keys-inaccessible'] = (not Path('/mnt/bsdseed').exists()
        and not os.access('/dev/sr0', os.R_OK)
        and not os.access('/etc/ssh/ssh_host_ed25519_key', os.R_OK))
    if not all(cases.values()):
        return {'passed': False, 'cases': cases}
    home_path = None
    with tempfile.TemporaryDirectory(prefix='qualification-', dir='/home/bsdcli') as tmp:
        home = Path(tmp)
        home_path = home
        for name, content in [('config', ''), ('credentials', ''), ('ca.pem', ca_text),
                              ('wrong-ca.pem', wrong_ca_text)]:
            (home / name).write_text(content)
            (home / name).chmod(0o600)
        env = environment(home, SYNTHETIC_KEY, SYNTHETIC_SECRET)
        rc, out, err = bounded([str(CLI), '--version'], env, home)
        cases['pinned-cli-version'] = rc == 0 and out.startswith(b'aws-cli/2.37.7 ')
        for port in PORTS:
            rc, out, err = bounded(arguments(port, home / 'ca.pem'), env, home)
            cases['verified-tls-endpoint-' + str(port)] = rc != 0 and not out and b'InvalidClientTokenId' in err
        rc, out, err = bounded(arguments(PORTS[0], home / 'wrong-ca.pem'), env, home)
        cases['wrong-ca-rejects'] = rc != 0 and not out and b'SSL validation failed' in err
        with socket.socket() as forbidden:
            forbidden.bind(('127.0.0.1', 19445))
            forbidden.listen()
            forbidden.settimeout(.2)
            rc, out, err = bounded(arguments(PORTS[1], home / 'ca.pem'), env, home)
            cases['redirect-does-not-succeed'] = rc != 0 and not out
            try:
                conn, _ = forbidden.accept()
                conn.close()
                cases['redirect-listener-uncontacted'] = False
            except socket.timeout:
                cases['redirect-listener-uncontacted'] = True
        cases.update(limit_checks(env, home))
        cases['private-input-modes'] = all((home / name).stat().st_mode & 0o777 == 0o600
                                          for name in ('config', 'credentials', 'ca.pem', 'wrong-ca.pem'))
        cases['fresh-environment'] = not any(name in env for name in
            ('AWS_PROFILE', 'AWS_WEB_IDENTITY_TOKEN_FILE', 'AWS_CONTAINER_CREDENTIALS_FULL_URI',
             'HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'PYTHONPATH', 'AWS_DATA_PATH'))
    cases['private-input-cleanup'] = not home_path.exists()
    return {'passed': all(cases.values()), 'cases': cases}


def main():
    try:
        data = sys.stdin.buffer.read(65537)
        if len(data) > 65536:
            raise ValueError('request limit')
        request = json.loads(data)
        if sys.argv[1:] == ['--workflow']:
            print(json.dumps(workflow(request)))
            return 0
        if sys.argv[1:]:
            raise ValueError('invalid guest mode')
        if set(request) != {'ca', 'wrong_ca'} or any(not isinstance(v, str) or len(v) > 16384 for v in request.values()):
            raise ValueError('invalid qualification request')
        print(json.dumps(qualify(request['ca'], request['wrong_ca'])))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, TimeoutError, subprocess.SubprocessError) as error:
        category = str(error) if isinstance(error, RuntimeError) and str(error) in ('client-command', 'client-options', 'client-input', 'client-tls', 'client-connect') else type(error).__name__
        failure = {'passed': False, 'error': 'CLI command failed', 'failure_kind': category}
        if isinstance(error, CleanupDebt):
            failure.update(cleanup_debt=True, cleanup_failures=error.failures,
                           primary_failure_kind=error.primary_kind)
        if hasattr(error, 'diagnostic'):
            failure['diagnostic'] = error.diagnostic
        print(json.dumps(failure))
        return 1


if __name__ == '__main__':
    sys.exit(main())

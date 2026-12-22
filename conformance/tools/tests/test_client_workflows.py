# SPDX-License-Identifier: BSD-3-Clause
"""Public workflow assertions must reject unsafe commands, false denials and fake expiry."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('client_workflows', TOOLS / 'client-workflows.py')
w = importlib.util.module_from_spec(spec)
spec.loader.exec_module(w)

class WorkflowTests(unittest.TestCase):
    def test_sdk_report_checks_the_supplied_binary_before_lab_start(self):
        root = 'github.com/aws/aws-sdk-go-v2'
        pins = dict(line.split() for line in (TOOLS.parent / 'go.mod').read_text().splitlines()
                    if line.strip().startswith(root) and len(line.split()) == 2)
        modules = [{'Path': path, 'Version': version} for path, version in pins.items()]
        info = {'Path': 'github.com/gonz0w/aervium-conformance/cmd/client-workflow', 'Deps': modules}
        expected = (f"root {pins[root]} / IAM {pins[root + '/service/iam']} / "
                    f"STS {pins[root + '/service/sts']} / credentials {pins[root + '/credentials']}")
        args = SimpleNamespace(server=Path('server'), sdk=Path('alternate-client'))
        with patch.object(w.resource, 'setrlimit'), patch.object(w.signal, 'signal'), \
                patch.object(w.signal, 'alarm'), patch.object(w.vm, 'digest', return_value='a'*64) as digest, \
                patch.object(w.vm, 'checked', return_value=json.dumps(info).encode()) as checked, \
                patch.object(w.vm, 'qualify', return_value={'passed': False}) as qualify:
            self.assertEqual(w.run(args)['sdk_versions'], expected)
            self.assertEqual(checked.call_args.args[0][-1], str(args.sdk.resolve()))
            qualify.assert_called_once()
            digest.side_effect = lambda path: 'b'*64 if path == args.sdk and qualify.called else 'a'*64
            qualify.reset_mock()
            changed = w.run(args)
            self.assertFalse(changed['passed'])
            self.assertEqual(changed['failure_kind'], 'ValueError')
            self.assertNotIn('qualification', changed)
            qualify.reset_mock()
            without_credentials = [d for d in modules if d['Path'] != root + '/credentials']
            for bad in [dict(info, Path='other'), dict(info, Deps=without_credentials),
                        dict(info, Deps=modules + modules[:1]),
                        dict(info, Deps=[dict(modules[0], Version='v0.0.0'), *modules[1:]]),
                        dict(info, Deps=[dict(modules[0], Replace={}), *modules[1:]])]:
                checked.return_value = json.dumps(bad).encode()
                with self.assertRaises(ValueError):
                    w.run(args)
            qualify.assert_not_called()

    def request(self):
        return {'operation': 'GetCallerIdentity', 'parameters': {}, 'ca': 'synthetic-ca',
                'credentials': {'key': 'synthetic-key', 'secret': 'synthetic-secret', 'token': ''}}

    def test_boundary_rejects_arbitrary_commands_flags_urls_files_and_inputs(self):
        request = self.request()
        failures = [dict(request, operation='GetSessionToken'), dict(request, endpoint='https://example.com'),
                    dict(request, parameters={'Debug': True}), dict(request, credentials={'key': 'only'}),
                    dict(request, ca=''), dict(request, credentials={'key':'key','secret':'secret','token':42})]
        for value in ('file:///tmp/private', '--debug', 'https://example.com'):
            failures.append(dict(request, operation='CreateUser', parameters={'UserName':value}))
        failures.append(dict(request, operation='AssumeRole', parameters={'RoleArn':'role','RoleSessionName':'session','DurationSeconds':899}))
        failures.append(dict(request, operation='PutUserPolicy', parameters={'UserName':'name','PolicyName':'read','PolicyDocument':'file:///tmp/private'}))
        for invalid in failures:
            with self.subTest(invalid=invalid['operation']), self.assertRaises((ValueError,TypeError)):
                w.guest.workflow_arguments(invalid, Path('/private/ca.pem'))
        argv = w.guest.workflow_arguments(request, Path('/private/ca.pem'))
        self.assertIn('https://127.0.0.1:19444', argv)
        self.assertNotIn('synthetic-secret', argv)
        self.assertEqual(argv[-1], '{}')

    def test_client_receipt_rejects_missing_fields_extra_logs_wrong_errors_status(self):
        for kind, responses in [('cli',[{}, {'result':{},'code':'AccessDenied','stderr':'private'}, {'result':{},'code':'TransportFailure'}, {'result':[],'code':'AccessDenied'}]),
                                ('sdk',[{'result':{},'code':'AccessDenied','status':200},{'result':{},'code':'AccessDenied','status':True}])]:
            for response in responses:
                client = w.Client(kind, lambda _: response, 'ca','000000000001',self.request()['credentials'],'prefix-',[])
                with self.assertRaises(RuntimeError):
                    client.request('CreateUser',{'UserName':'prefix-denied'},code='AccessDenied')
        client = w.Client('sdk',lambda _: {'result':{},'code':'AccessDenied','status':403},'ca','000000000001',self.request()['credentials'],'prefix-',[])
        self.assertEqual(client.request('CreateUser',{'UserName':'prefix-denied'},code='AccessDenied'),{})

    def test_expiry_requires_real_elapsed_time_and_two_server_denials(self):
        calls, cases, observations = [], [], []
        def call(request):
            calls.append(request['operation'])
            return {'result':{},'code':'ExpiredTokenException'}
        client = w.Client('cli',call,'ca','000000000001',self.request()['credentials'],'prefix-',cases)
        client.sessions=[{'credentials':self.request()['credentials'],'expiration':1900,'issued_before':1000,'monotonic_before':10,'path':'user'}]
        with patch.object(w.time,'time',return_value=1902),patch.object(w.time,'monotonic',return_value=11):
            with self.assertRaises(RuntimeError):client.expiry(observations)
        self.assertFalse(calls)
        cases.clear()
        with patch.object(w.time,'time',return_value=1902),patch.object(w.time,'monotonic',return_value=912):
            client.expiry(observations)
        self.assertEqual(calls,['GetCallerIdentity','GetUser'])
        self.assertEqual(observations[0]['elapsed_monotonic_seconds'],902)
        self.assertNotIn('synthetic-secret',json.dumps(observations+cases))
        calls.clear()
        with patch.object(w.time,'time',return_value=1902),patch.object(w.time,'monotonic',return_value=1000):
            with self.assertRaises(RuntimeError):client.expiry([])
        self.assertFalse(calls)

    def test_cleanup_continues_after_role_failure_and_deletes_every_user_input(self):
        calls=[]
        def call(request):
            operation,params=request['operation'],request['parameters']
            calls.append((operation,params))
            if operation=='ListRolePolicies':raise RuntimeError('synthetic loss')
            output={'GetUser':{'User':{'UserName':params.get('UserName')}},'ListUserPolicies':{'IsTruncated':False,'PolicyNames':['read']},
                    'ListAccessKeys':{'IsTruncated':False,'AccessKeyMetadata':[{'AccessKeyId':'synthetic-key'}]}}
            if operation=='GetUser' and sum(o=='GetUser' for o,_ in calls)%2==0:
                return {'result':{},'code':'NoSuchEntity'}
            return {'result':output.get(operation,{}),'code':''}
        client=w.Client('cli',call,'ca','000000000001',self.request()['credentials'],'prefix-',[])
        client.roles=['prefix-role'];client.users=['prefix-a','prefix-b']
        self.assertFalse(client.cleanup())
        self.assertEqual([params['UserName'] for operation,params in calls if operation=='DeleteUser'],['prefix-a','prefix-b'])
        for name in ('prefix-a','prefix-b'):
            operations=[operation for operation,params in calls if params.get('UserName')==name]
            self.assertLess(operations.index('DeleteUserPolicy'),operations.index('DeleteUser'))
            self.assertLess(operations.index('DeleteAccessKey'),operations.index('DeleteUser'))
        self.assertFalse(client.cases[-1]['passed'])

    def test_workflow_private_home_removed_on_cli_failure_and_error_redacted(self):
        request=self.request()
        with tempfile.TemporaryDirectory() as tmp:
            original=w.guest.tempfile.TemporaryDirectory
            # Share no real VM or executable; exercise actual command/home/error boundary.
            with patch.object(w.guest.os,'getuid',return_value=1001),patch.object(w.guest.os,'geteuid',return_value=1001), \
                 patch.object(w.guest.Path,'read_bytes',return_value=b'synthetic'), \
                 patch.object(w.guest,'CLI_SHA256',w.hashlib.sha256(b'synthetic').hexdigest()), \
                 patch.object(w.guest.resource,'setrlimit'), \
                 patch.object(w.guest.tempfile,'TemporaryDirectory',side_effect=lambda **_: original(dir=tmp)), \
                 patch.object(w.guest,'bounded',return_value=(1,b'',b'Transport error synthetic-secret')):
                with self.assertRaises(RuntimeError):w.guest.workflow(request)
            self.assertEqual(list(Path(tmp).iterdir()),[])
            with patch.object(w.guest.os,'getuid',return_value=1001),patch.object(w.guest.os,'geteuid',return_value=1001), \
                 patch.object(w.guest.Path,'read_bytes',return_value=b'synthetic'), \
                 patch.object(w.guest,'CLI_SHA256',w.hashlib.sha256(b'synthetic').hexdigest()),patch.object(w.guest.resource,'setrlimit'), \
                 patch.object(w.guest.tempfile,'TemporaryDirectory',side_effect=lambda **_: original(dir=tmp)), \
                 patch.object(w.guest,'bounded') as bounded:
                for suffix in (b'', b' (reached max retries: 0)'):
                    bounded.return_value=(1,b'',b'aws: [ERROR]: An error occurred (AccessDenied) when calling the GetCallerIdentity operation' + suffix + b': synthetic-secret\n')
                    receipt=w.guest.workflow(request)
                    self.assertEqual(receipt,{'result':{},'code':'AccessDenied'})
                for suffix in (b' (reached max retries: 1)', b' unexpected'):
                    bounded.return_value=(1,b'',b'aws: [ERROR]: An error occurred (AccessDenied) when calling the GetCallerIdentity operation' + suffix + b': synthetic-secret\n')
                    with self.assertRaises(RuntimeError):w.guest.workflow(request)
                bounded.return_value=(1,b'',b'unknown prefix An error occurred (AccessDenied) when calling the GetCallerIdentity operation: synthetic-secret')
                with self.assertRaises(RuntimeError):w.guest.workflow(request)
            self.assertEqual(receipt,{'result':{},'code':'AccessDenied'})
            self.assertNotIn('synthetic-secret',json.dumps(receipt))
            self.assertEqual(list(Path(tmp).iterdir()),[])

if __name__=='__main__':unittest.main()

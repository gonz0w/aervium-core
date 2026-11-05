# SPDX-License-Identifier: BSD-3-Clause
"""Bounded operator audit checks; never return raw records or failure values."""
from datetime import datetime, timezone
import json
import re

IAM_ACTIONS = frozenset((
    'CreateUser', 'GetUser', 'ListUsers', 'DeleteUser', 'CreateAccessKey',
    'ListAccessKeys', 'UpdateAccessKey', 'DeleteAccessKey', 'PutUserPolicy',
    'GetUserPolicy', 'ListUserPolicies', 'DeleteUserPolicy', 'CreateRole',
    'GetRole', 'ListRoles', 'DeleteRole', 'UpdateAssumeRolePolicy',
    'PutRolePolicy', 'GetRolePolicy', 'ListRolePolicies', 'DeleteRolePolicy',
))
STS_ACTIONS = frozenset(('GetCallerIdentity', 'AssumeRole'))
MUTATIONS = frozenset(action for action in IAM_ACTIONS | STS_ACTIONS
                      if not action.startswith(('Get', 'List')))
CODES = frozenset((
    'MissingAuthenticationToken', 'SignatureDoesNotMatch',
    'UnrecognizedClientException', 'ExpiredTokenException',
    'InvalidClientTokenId', 'AccessDenied', 'InvalidParameterValue',
    'ValidationError', 'InvalidQueryParameter', 'MissingAction',
    'MissingParameter', 'MalformedPolicyDocument', 'InvalidAction',
    'NoSuchEntity', 'EntityAlreadyExists', 'DeleteConflict', 'LimitExceeded',
    'RequestExpired', 'ServiceUnavailable', 'InternalFailure',
))
WARNING = (b'Developer probe only: identity state resets on restart; all 23 scoped '
           b'IAM/STS operations are implemented; users, roles, keys and sessions '
           b'are ephemeral.')
ID = re.compile(r'(?:AIDA|AROA)[A-Z2-7]{17}\Z')


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('ambiguous audit')
        result[key] = value
    return result


def audit_checks(data, bundle):
    """Check schema/redaction and complete per-request attempt/result ordering.

    This does not claim durable audit or compare log IDs to every wire response.
    The API probe separately checks response/header request-ID correlation.
    """
    if not data or len(data) > 16 << 20:
        return False, False
    forbidden = [bundle['access_key_id'], bundle['secret_access_key'],
                 'synthetic-private-session-canary', 'synthetic-private-token-canary']
    if any(value and value.encode() in data for value in forbidden):
        return False, False
    if re.search(rb'(?:AKIA|ASIA)[A-Z2-7]{16}', data):
        return False, False
    groups = {}
    try:
        warning_count = 0
        for line in data.splitlines():
            if line == WARNING:
                warning_count += 1
                continue
            if not line or len(line) > 4096:
                return False, False
            event = json.loads(line, object_pairs_hook=unique_object)
            required = {'time', 'request_id', 'service', 'action', 'account',
                        'result', 'phase', 'latency_us'}
            if not isinstance(event, dict) or not required <= event.keys() or event.keys() - required - {'principal_id', 'resource_id', 'code'}:
                return False, False
            if any(not isinstance(value, str) for key, value in event.items() if key != 'latency_us'):
                return False, False
            if type(event['latency_us']) is not int or event['latency_us'] < 0:
                return False, False
            if not re.fullmatch(r'[0-9a-f]{32}', event['request_id']):
                return False, False
            timestamp = datetime.fromisoformat(event['time'].replace('Z', '+00:00'))
            if timestamp.tzinfo != timezone.utc or event['account'] != bundle['account']:
                return False, False
            actions = {'iam': IAM_ACTIONS, 'sts': STS_ACTIONS}.get(event['service'])
            if actions is None or event['action'] not in actions | {'unknown', 'unsupported'}:
                return False, False
            for field in ('principal_id', 'resource_id'):
                if field in event and not ID.fullmatch(event[field]):
                    return False, False
            if event['phase'] == 'attempt':
                if event['result'] != 'attempt' or 'code' in event or event['action'] not in MUTATIONS:
                    return False, False
            elif event['phase'] == 'result':
                if event['result'] == 'success':
                    if 'code' in event:
                        return False, False
                elif event['result'] != 'error' or event.get('code') not in CODES:
                    return False, False
            else:
                return False, False
            groups.setdefault(event['request_id'], []).append(event)
        if warning_count != 1 or not groups:
            return False, False
        complete = True
        for events in groups.values():
            final = events[-1]
            if final['phase'] != 'result' or len(events) > 2:
                complete = False
                continue
            if len(events) == 2:
                first = events[0]
                if first['phase'] != 'attempt' or any(first.get(field) != final.get(field) for field in ('service', 'action', 'account', 'principal_id')):
                    complete = False
                if final['result'] == 'success' and first.get('resource_id') != final.get('resource_id'):
                    complete = False
            elif final['result'] == 'success' and final['action'] in MUTATIONS:
                complete = False
        return True, complete
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
        return False, False

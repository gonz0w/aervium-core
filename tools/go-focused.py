#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run the selected regression lane; unsupported local selections fail closed."""
import argparse
import importlib.util
import os
import re
import subprocess

spec = importlib.util.spec_from_file_location('ci_profile', 'tools/ci-profile.py')
selector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selector)


def commands(plan):
    if plan['profile'] != 'focused' or not plan.get('packages'):
        raise ValueError('Focused selection unavailable; run make go-quality')
    packages = plan['packages']
    tests = plan['tests']
    # Whole-repository checks catch compilation, static and dependency regressions.
    result = [['sh', 'tools/go-checks.sh']]
    result.append(['sh', 'tools/go.sh', 'test', *packages, '-count=1'])
    race = ['sh', 'tools/go.sh', 'test', '-race', *packages, '-count=1']
    if tests:
        race += ['-run', '^(' + '|'.join(re.escape(test) for test in tests) + ')$']
    result.append(race)
    return result


def verify_inventory(plan, run=subprocess.run):
    if not plan['tests']:
        return
    result = run(['sh', 'tools/go.sh', 'test', *plan['packages'], '-list', '.'],
                 check=True, capture_output=True, text=True)
    available = set(result.stdout.splitlines())
    if set(plan['tests']) - available:
        raise ValueError('Focused test inventory differs from compiled tests; run make go-quality')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--files', nargs='+', help='explicit affected paths for local iteration')
    args = parser.parse_args()
    if args.files:
        plan = selector.selection(args.files)
    else:
        plan = selector.plan(os.environ.get('CI_EVENT', ''), os.environ.get('BASE_SHA', ''),
                             os.environ.get('HEAD_SHA', ''))
    try:
        lane = commands(plan)
        verify_inventory(plan)
    except ValueError as error:
        parser.error(str(error))
    print('Focused packages: ' + ', '.join(plan['packages']), flush=True)
    print('Race tests: ' + (', '.join(plan['tests']) or 'all tests in affected packages'), flush=True)
    for command in lane:
        subprocess.run(command, check=True)


if __name__ == '__main__':
    main()

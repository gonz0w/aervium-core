#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run every compiled race test/seed/example in bounded, complete batches."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import re
import subprocess


def inventory(output):
    packages, finished, names = set(), set(), {}
    for line in output.splitlines():
        event = json.loads(line)
        if not isinstance(event, dict):
            raise ValueError('Invalid compiled race inventory')
        package = event.get('Package')
        if not isinstance(package, str):
            continue  # Go build events have ImportPath, not Package.
        if event.get('Action') == 'start':
            if package in packages:
                raise ValueError('Duplicate compiled package')
            packages.add(package)
            names[package] = []
        elif event.get('Action') in ('pass', 'skip'):
            if package in finished:
                raise ValueError('Duplicate compiled package completion')
            finished.add(package)
        elif event.get('Action') in ('fail', 'build-fail'):
            raise ValueError('Compiled race inventory failed')
        elif event.get('Action') == 'output':
            for name in event.get('Output', '').splitlines():
                if not name.startswith(('Test', 'Fuzz', 'Example', 'Benchmark')):
                    continue
                if not re.fullmatch(r'(?:Test|Fuzz|Example|Benchmark)[A-Za-z0-9_]*', name):
                    raise ValueError('Malformed compiled test name')
                if name.startswith('Benchmark'):
                    continue  # Ordinary go test does not execute benchmarks.
                if package not in names or package in finished or name in names[package]:
                    raise ValueError('Unowned or duplicate compiled test name')
                names[package].append(name)
    if not packages or packages != finished:
        raise ValueError('Incomplete compiled race inventory')
    return {package: sorted(names[package]) for package in sorted(packages)}


def verify(plan, compiled):
    actual = Counter((package, name) for package, names in plan for name in names)
    expected = Counter((package, name) for package, names in compiled.items() for name in names)
    empty = Counter(package for package, names in plan if not names)
    expected_empty = Counter(package for package, names in compiled.items() if not names)
    if actual != expected or empty != expected_empty or {package for package, _ in plan} != set(compiled):
        raise ValueError('Race batches omit or duplicate compiled cases/packages')


def batches(compiled):
    plan = []
    for package, names in compiled.items():
        if not names:
            plan.append((package, []))
        else:
            for index in range(min(4, len(names))):
                plan.append((package, names[index::4]))
    verify(plan, compiled)
    return plan


def command(package, names):
    pattern = '^(' + '|'.join(re.escape(name) for name in names) + ')$' if names else '^$'
    return ['sh', 'tools/go.sh', 'test', '-race', package, '-count=1',
            '-timeout=30m', '-run', pattern]


def execute(plan, run=subprocess.run):
    def check(batch):
        package, names = batch
        print(f'Full race batch: {package}: {len(names)} compiled cases: ' + ', '.join(names), flush=True)
        result = run(command(package, names), check=False).returncode
        print(f'Full race batch result: {package}: {len(names)} compiled cases: exit {result}', flush=True)
        return result

    # At most two test processes, each using the existing four-worker Go wrapper.
    # Join every submitted batch even after another fails; no successful subset
    # can turn an unfinished/failed full inventory into a passing checkpoint.
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(check, plan))
    return 1 if any(result != 0 for result in results) else 0


def main():
    listed = subprocess.run(['sh', 'tools/go.sh', 'test', '-race', '-json',
                             '-list', '.', './...'], check=True, stdout=subprocess.PIPE, text=True)
    compiled = inventory(listed.stdout)
    plan = batches(compiled)
    digest = hashlib.sha256(json.dumps(compiled, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    print(f'Full race inventory: {len(compiled)} packages, '
          f'{sum(map(len, compiled.values()))} top-level tests/fuzz targets/examples, '
          f'{len(plan)} batches; max 2 concurrent processes; sha256 {digest}', flush=True)
    return execute(plan)


if __name__ == '__main__':
    raise SystemExit(main())

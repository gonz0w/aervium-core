#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Select work inside the required job; uncertain changes receive full quality."""
import os
import re
import subprocess
from pathlib import PurePosixPath


def profile(event, base='', head='', run=subprocess.run):
    if event == 'push':
        # Protected main only accepts reviewed PRs with passing quality checks.
        return 'foundation'
    if event != 'pull_request' or not all(re.fullmatch('[0-9a-f]{40}', sha) for sha in (base, head)):
        return 'full'
    try:
        result = run(['git', 'diff', '--name-only', '--no-renames', '-z', base + '...' + head],
                     capture_output=True, check=True)
        names = [name for name in result.stdout.decode().split('\0') if name]
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return 'full'
    if not names:
        return 'full'
    for name in names:
        path = PurePosixPath(name)
        documentation = (path.suffix == '.md' and len(path.parts) == 1
                         or path.parts[0] == 'docs' and path.suffix in ('.md', '.json')
                         or name == 'LICENSE')
        if not documentation:
            return 'full'
    return 'foundation'


if __name__ == '__main__':
    print(profile(os.environ.get('CI_EVENT', ''), os.environ.get('BASE_SHA', ''),
                  os.environ.get('HEAD_SHA', '')))

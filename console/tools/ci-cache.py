#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Attach a scoped local cache, retaining the same repository's pre-rename cache."""
import os
import platform
from pathlib import Path

REPOSITORIES = {name: name for name in
                ('aervium-core', 'aervium-conformance', 'aervium-console')}
REPOSITORIES.update({name.replace('aervium', 'bsdcloud'): name
                     for name in tuple(REPOSITORIES)})


def attach(root, tool_cache, repository):
    owner, separator, name = repository.partition('/')
    if owner != 'gonz0w' or separator != '/' or name not in REPOSITORIES:
        raise ValueError('unrecognized repository')
    version = (root / '.python-version').read_text().strip()
    if platform.python_version() != version:
        raise ValueError('install the exact .python-version on the local runner')
    canonical = REPOSITORIES[name]
    profile = platform.system() + '-' + platform.machine() + '-' + version
    destination = tool_cache.resolve() / 'aervium' / canonical / profile
    legacy = tool_cache.resolve() / 'bsdcloud' / canonical.replace('aervium', 'bsdcloud') / profile
    # Reuse only the explicit alias of this repository, never a sibling's cache.
    if not destination.exists() and legacy.is_dir():
        destination = legacy
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    link = root / '.tools'
    if link.is_symlink() and link.resolve() == destination:
        return
    if link.exists() or link.is_symlink():
        raise ValueError('checkout must clean .tools before attaching the cache')
    link.symlink_to(destination, target_is_directory=True)


if __name__ == '__main__':
    attach(Path.cwd(), Path(os.environ['RUNNER_TOOL_CACHE']), os.environ['GITHUB_REPOSITORY'])

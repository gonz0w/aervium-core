#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Attach a per-repository local cache after checkout has cleaned its workspace."""
import os
import platform
from pathlib import Path


def attach(root, tool_cache, repository):
    if repository not in ('gonz0w/bsdcloud-core', 'gonz0w/bsdcloud-conformance', 'gonz0w/bsdcloud-console'):
        raise ValueError('unrecognized repository')
    version = (root / '.python-version').read_text().strip()
    if platform.python_version() != version:
        raise ValueError('install the exact .python-version on the local runner')
    destination = tool_cache.resolve() / 'bsdcloud' / repository.split('/')[1] / (platform.system() + '-' + platform.machine() + '-' + version)
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    link = root / '.tools'
    if link.is_symlink() and link.resolve() == destination:
        return
    if link.exists() or link.is_symlink():
        raise ValueError('checkout must clean .tools before attaching the cache')
    link.symlink_to(destination, target_is_directory=True)


if __name__ == '__main__':
    attach(Path.cwd(), Path(os.environ['RUNNER_TOOL_CACHE']), os.environ['GITHUB_REPOSITORY'])

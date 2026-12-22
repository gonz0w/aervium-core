#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Attach an explicitly selected component cache within the Core namespace."""
import argparse
import importlib.util
import os
import platform
import shutil
from pathlib import Path

# Sibling loading preserves path-based caller imports without changing sys.path.
_guard_spec = importlib.util.spec_from_file_location('storage_guard', Path(__file__).with_name('storage_guard.py'))
_guard = importlib.util.module_from_spec(_guard_spec)
_guard_spec.loader.exec_module(_guard)
allocated_bytes, check_capacity = _guard.allocated_bytes, _guard.check_capacity


def storage_preflight(paths):
    if not paths:
        raise ValueError('no existing output root for storage preflight')
    if len({path.stat().st_dev for path in paths}) != 1:
        raise ValueError('cache roots need separate budgets for different filesystems')
    used = allocated_bytes(paths)
    disk = shutil.disk_usage(paths[0])
    free = disk.free
    reserve = min(200_000_000_000, disk.total // 10)
    problems = check_capacity(used, free, 2_000_000_000, 20_000_000_000, reserve)
    print(f'cache_allocated_bytes={used} host_free_bytes={free} peak_bytes=2000000000')
    if problems:
        raise ValueError('; '.join(problems))


REPOSITORIES = {'aervium-core', 'bsdcloud-core'}
COMPONENTS = {'core': '', 'console': 'console', 'conformance': 'conformance'}


def contained_directory(path, base):
    """Refuse redirected namespaces, including links to a sibling cache."""
    if path.resolve() != path or not path.is_relative_to(base):
        raise ValueError('cache namespace must be contained without symlink redirection')
    if path.exists() and not path.is_dir():
        raise ValueError('cache destination must be a directory')


def module_identity(checkout, component):
    manifest = checkout / 'go.mod'
    expected = 'module github.com/gonz0w/aervium-' + component
    if manifest.is_symlink() or not manifest.is_file() or manifest.read_text().splitlines()[:1] != [expected]:
        raise ValueError('component module identity mismatch')


def attach(root, tool_cache, repository, component='core'):
    owner, separator, name = repository.partition('/')
    if owner != 'gonz0w' or separator != '/' or name not in REPOSITORIES:
        raise ValueError('combined repository must use its Core identity')
    if component not in COMPONENTS:
        raise ValueError('unknown component')
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('checkout root must be a real directory')
    root = root.resolve()
    module_identity(root, 'core')
    checkout = root / COMPONENTS[component]
    if checkout.is_symlink() or checkout.resolve() != checkout or not checkout.is_dir():
        raise ValueError('component checkout must be a contained real directory')
    module_identity(checkout, component)
    version_file = checkout / '.python-version'
    if version_file.is_symlink() or not version_file.is_file():
        raise ValueError('component Python pin must be a regular file')
    version = version_file.read_text().strip()
    if platform.python_version() != version:
        raise ValueError('install the exact .python-version on the local runner')
    base = Path(tool_cache).resolve()
    profile = platform.system() + '-' + platform.machine() + '-' + version
    if any('/' in value or '\\' in value or value in ('', '.', '..') for value in (platform.system(), platform.machine(), version)):
        raise ValueError('invalid platform cache profile')
    namespace = base / 'aervium' / 'aervium-core'
    destination = namespace / profile if component == 'core' else namespace / 'components' / component / profile
    contained_directory(destination, base)
    legacy_namespace = base / 'bsdcloud' / 'bsdcloud-core'
    legacy = legacy_namespace / profile
    # Only Core retains its own pre-rename alias. Children have no sibling fallback.
    if component == 'core' and not destination.exists() and legacy.exists():
        contained_directory(legacy, base)
        destination = legacy
    link = checkout / '.tools'
    reuse = link.is_symlink() and link.resolve() == destination and destination.is_dir()
    if not reuse:
        if link.exists() or link.is_symlink():
            raise ValueError('checkout must clean .tools before attaching the cache')
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        contained_directory(destination, base)

    # Only the inactive namespace may be absent. Never silently omit an unreadable root.
    active, other = (legacy_namespace, namespace) if destination == legacy else (namespace, legacy_namespace)
    contained_directory(other, base)
    roots = [active]
    try:
        other.stat()
    except FileNotFoundError:
        pass
    else:
        roots.append(other)
    storage_preflight(roots)
    if not reuse:
        link.symlink_to(destination, target_is_directory=True)
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('component', choices=tuple(COMPONENTS))
    args = parser.parse_args()
    attach(Path.cwd(), Path(os.environ['RUNNER_TOOL_CACHE']), os.environ['GITHUB_REPOSITORY'], args.component)

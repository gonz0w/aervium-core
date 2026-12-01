#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Verify the FreeBSD action's downloaded anyvm.py before setup or execution."""
import hashlib
import os
from pathlib import Path
import sys
from types import ModuleType


def main():
    args = sys.argv[1:]
    verify_only = args[:1] == ['--verify-only']
    if verify_only:
        args = args[1:]
    helper = Path(__file__).with_name('anyvm.py')
    if args[:1] != [str(helper)] or (verify_only and len(args) != 1):
        raise SystemExit('unexpected FreeBSD helper invocation')

    # Read at most one byte beyond the size of the reviewed anyvm 0.7.7 asset.
    with helper.open('rb') as source:
        payload = source.read(632_034 + 1)
    if len(payload) > 632_034 or hashlib.sha256(payload).hexdigest() != os.environ.get('AERVIUM_ANYVM_SHA256'):
        raise SystemExit('FreeBSD helper SHA-256 verification failed')

    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        # On the hosted Linux runner, procfs identifies this process's executable
        # even if host setup replaces the file at sys.executable between calls.
        executable = Path('/proc/self/exe') if sys.platform == 'linux' else Path(sys.executable)
        with executable.open('rb') as stream:
            executable_sha = hashlib.file_digest(stream, 'sha256').hexdigest()
        phase = 'download verification' if verify_only else 'launch'
        with Path(summary).open('a', encoding='utf-8') as stream:
            stream.write(f'\nAnyVM {phase} used {sys.implementation.name} {sys.version.split()[0]}, '
                         f'executable SHA-256 `{executable_sha}`.\n')

    if verify_only:
        return

    # Execute the verified bytes. Reopening the download here could select a
    # different file. Preserve the script identity used by anyvm's CLI.
    module = ModuleType('__main__')
    module.__file__ = str(helper)
    module.__cached__ = None
    sys.modules['__main__'] = module
    sys.argv = args
    exec(compile(payload, str(helper), 'exec', dont_inherit=True), module.__dict__)


if __name__ == '__main__':
    main()

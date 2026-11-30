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

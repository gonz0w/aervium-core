#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Size-aware, read-only local output guard; no data removal or native work."""
import argparse
import importlib.util
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location('cache_preflight', Path(__file__).with_name('ci-cache.py'))
cache = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cache)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', action='append', type=Path, required=True)
    args = parser.parse_args()
    try:
        cache.storage_preflight(args.output)
        return 0
    except (OSError, ValueError) as error:
        print(f'storage preflight refused: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

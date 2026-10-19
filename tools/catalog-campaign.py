#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""One explicit catalog campaign with an unreaped group anchor and one origin.

No native launch occurs on import. The CLI is an execution boundary requiring
the separately reviewed exact candidate/input/effects authorization.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

TOTAL, WORK, CLEANUP_END = 7200, 6900, 7170
SCRATCH = 6 << 30
MAX_FILES = 512
LIVE = {}  # Holds unreaped handles while this supervisor remains alive.


def scratch_bytes(root):
    total, count = 0, 0
    def walk_error(error):
        raise ValueError('owned scratch traversal unknown') from error
    for base, directories, files in os.walk(root, followlinks=False, onerror=walk_error):
        count += len(directories) + len(files)
        if count > MAX_FILES:
            raise ValueError('owned scratch entry cap')
        for name in directories + files:
            path = Path(base) / name
            try:
                info = path.lstat()
            except FileNotFoundError:
                # Concurrent removal of owned bootstrap/config files is normal.
                # This is an observed limit; a later scan sees new entries.
                continue
            if stat.S_ISLNK(info.st_mode):
                raise ValueError('owned scratch alias')
            if name in files:
                total += info.st_size
                if total > SCRATCH:
                    raise ValueError('owned scratch byte cap')
    return total


def group_rows(group, timeout):
    # Metadata only. The anchor remains our unreaped child until proof finishes.
    raw = subprocess.run(['/bin/ps', '-axo', 'pid=,pgid=,stat='], check=True,
                         capture_output=True, timeout=timeout).stdout
    if len(raw) > 4 << 20:
        raise ValueError('process proof cap')
    return [(int(pid), state) for row in raw.decode('ascii').splitlines()
            if row.strip() for pid, pgid, state in [row.split()]
            if int(pgid) == group]


def supervise(argv, directory, *, clock=time.monotonic, launch=subprocess.Popen,
              observe=group_rows, inspect_wait=os.waitid, sleep=time.sleep):
    origin = clock()
    context = dict(origin=origin, work_end=origin+WORK,
                   cleanup_end=origin+CLEANUP_END, hard_end=origin+TOTAL)
    directory = Path(directory)
    directory.mkdir(mode=0o700)  # exclusive one attempt, failure evidence retained
    child, primary, cancelled, rows, code = None, None, [], None, None
    def latch(number, _frame):
        cancelled.append(number)
    handlers = {n: signal.signal(n, latch) for n in (signal.SIGINT, signal.SIGTERM)}
    def remaining(end, cap):
        value = min(cap, end-clock())
        if value <= 0:
            raise TimeoutError('original catalog budget expired')
        return value
    def done():
        return inspect_wait(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    env = dict(PATH='/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin', HOME=str(directory),
               TMPDIR=str(directory), LANG='C', LC_ALL='C',
               AERVIUM_CATALOG_OUTER=json.dumps(context, sort_keys=True))
    try:
        with (directory / 'worker.log').open('xb') as log:
            if cancelled:
                raise InterruptedError('catalog cancelled before acquisition')
            child = launch(argv, env=env, cwd=directory, stdout=log,
                           stderr=subprocess.STDOUT, start_new_session=True)
            LIVE[child.pid] = child
            try:
                while True:
                    if cancelled:
                        raise InterruptedError('catalog cancelled')
                    remaining(context['work_end'], 1)
                    scratch_bytes(directory)
                    if done():
                        break
                    sleep(min(.1, remaining(context['work_end'], .1)))
            except BaseException as error:
                primary = type(error).__name__
            finally:
                # Keep the root unreaped through every group signal/probe. No
                # name/PID recovered from guest output grants signal authority.
                for number, end in ((signal.SIGTERM, context['cleanup_end']),
                                    (signal.SIGKILL, context['hard_end']-10)):
                    try:
                        rows = observe(child.pid, remaining(context['hard_end'], 2))
                        active = [pid for pid, state in rows if not state.startswith('Z')]
                        if active and primary is None:
                            primary = 'UnexpectedSurvivingChild'
                        if active:
                            os.killpg(child.pid, number)
                        while active and clock() < end:
                            sleep(min(.1, remaining(end, .1)))
                            rows = observe(child.pid, remaining(context['hard_end'], 2))
                            active = [pid for pid, state in rows if not state.startswith('Z')]
                        if not active:
                            break
                    except BaseException as error:
                        primary = primary or type(error).__name__
                rows = observe(child.pid, remaining(context['hard_end'], 2))
                if len(rows) != 1 or rows[0][0] != child.pid or not rows[0][1].startswith('Z'):
                    raise ValueError('owned catalog group remains or proof uncertain')
                code = child.wait(timeout=remaining(context['hard_end'], 5))
                LIVE.pop(child.pid, None)
                # No group lookup or signal after the sole root reap.
        path = directory/'worker'/'receipt.json'
        if path.is_symlink() or path.stat().st_size > 8 << 20:
            raise ValueError('worker receipt shape/size refused')
        result = json.loads(path.read_text())
        if result.get('passed') is not True:
            primary = primary or 'WorkerReceiptFailed'
        scratch_bytes(directory)
    except BaseException as error:
        primary = primary or type(error).__name__
        if child is not None and child.returncode is None:
            # A failed observer does not discard the fresh unreaped handle.
            # This group remains anchored by that child, never a recovered PID.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except OSError:
                pass
            # Transient proof/publication failure is not a reason to abandon an
            # owned returned root. Retry cleanup proof only, never native work,
            # within the same original budget, then perform the sole reap.
            for _ in range(128):
                try:
                    rows = observe(child.pid, remaining(context['hard_end'], 2))
                    if len(rows) == 1 and rows[0][0] == child.pid and rows[0][1].startswith('Z'):
                        code = child.wait(timeout=remaining(context['hard_end'], 5))
                        LIVE.pop(child.pid, None)
                        break
                except (OSError, ValueError, subprocess.SubprocessError, TimeoutError):
                    pass
                left = context['hard_end']-5-clock()
                if left <= 0:
                    break
                sleep(min(.1,left))
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
    receipt = dict(schema='aervium.catalog-campaign/v1', context=context,
                   root_pid=child.pid if child else None, exit=code,
                   failure=primary, cancellation=cancelled, pre_reap_group=rows,
                   owned_child_reaped=child is not None and child.returncode is not None,
                   per_file_hard_bytes=4 << 30, observed_tree_limit_bytes=SCRATCH,
                   storage_limit='RLIMIT_FSIZE is per file, includes anonymous QEMU COW. Aggregate namespace cap is observed; no aggregate OS disk quota.',
                   elapsed=clock()-origin,
                   limit='Cooperative OS calls; uninterruptible kernel/FS operations and host loss can leave debt. Never pass debt or retry. LIVE handles do not survive supervisor termination; a failed receipt grants no later PID signal authority.')
    receipt['passed'] = code == 0 and primary is None and not cancelled and receipt['owned_child_reaped'] and receipt['elapsed'] < TOTAL
    (directory/'campaign.json').write_text(json.dumps(receipt, indent=2)+'\n')
    return receipt


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('prepare', 'measure-packet', 'measure-fd'))
    p.add_argument('--measurement-artifact', type=Path)
    p.add_argument('--images', type=Path, required=True)
    p.add_argument('--packages', type=Path, required=True)
    p.add_argument('--private-output', type=Path, required=True)
    p.add_argument('--allowed-signers', type=Path, required=True)
    a = p.parse_args()
    argv = [sys.executable, '-I', '-B', str(Path(__file__).with_name('catalog-builder.py')), a.mode,
            '--images', str(a.images.resolve()), '--packages', str(a.packages.resolve()),
            '--private-output', str(a.private_output.resolve()/'worker'),
            '--allowed-signers', str(a.allowed_signers.resolve())]
    if a.measurement_artifact is not None:
        argv += ['--measurement-artifact', str(a.measurement_artifact.resolve())]
    if not supervise(argv, a.private_output)['passed']:
        raise SystemExit('Catalog campaign failed; retained custody/evidence, no retry or acceptance.')


if __name__ == '__main__':
    main()

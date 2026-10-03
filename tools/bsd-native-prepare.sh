#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
umask 077
export LC_ALL=C PAGER=cat
export PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin
[ "$(id -u)" -eq 0 ] || { echo 'VM patch preparation requires root.' >&2; exit 1; }
task_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
task_private="$task_root/.tools/native-private"
mkdir -p "$task_private/packages"
case $(uname -s) in
    FreeBSD)
        [ "$(uname -m)" = amd64 ]
        freebsd-version -u | grep -Eq '^15\.1-RELEASE(-p[0-9]+)?$'
        echo 'Applying verified FreeBSD base updates.'
        if pkg which -q /bin/sh > /dev/null 2>&1; then
            printf '%s\n' pkgbase > "$task_private/patch-method"
            pkg -o "PKG_CACHEDIR=$task_private/packages" update -r FreeBSD-base > "$task_private/patch-fetch.log" 2>&1 || {
                cat "$task_private/patch-fetch.log" >&2; exit 1;
            }
            pkg -o "PKG_CACHEDIR=$task_private/packages" upgrade -y -r FreeBSD-base > "$task_private/patch-install.log" 2>&1 || {
                cat "$task_private/patch-install.log" >&2; exit 1;
            }
        else
            printf '%s\n' freebsd-update > "$task_private/patch-method"
            freebsd-update --not-running-from-cron fetch > "$task_private/patch-fetch.log" 2>&1 || {
                cat "$task_private/patch-fetch.log" >&2; exit 1;
            }
            task_status=0
            freebsd-update install > "$task_private/patch-install.log" 2>&1 || task_status=$?
            # freebsd-update(8): status 2 means no updates are available to install.
            [ "$task_status" -eq 0 ] || [ "$task_status" -eq 2 ] || {
                cat "$task_private/patch-install.log" >&2; exit 1;
            }
        fi
        echo 'Installing native Python/Git test tools and retaining package archives.'
        pkg -o "PKG_CACHEDIR=$task_private/packages" install -y python314 git > "$task_private/packages.log" 2>&1 || {
            cat "$task_private/packages.log" >&2; exit 1;
        }
        ;;
    OpenBSD)
        [ "$(uname -m)" = amd64 ]
        [ "$(uname -r)" = 7.9 ]
        echo 'Applying verified OpenBSD base patches.'
        printf '%s\n' syspatch > "$task_private/patch-method"
        task_wait=0
        while pgrep -U 0 -qxf '/bin/ksh .*reorder_kernel$'; do
            [ "$task_wait" -lt 120 ] || { echo 'Kernel relink did not finish before deadline.' >&2; exit 1; }
            sleep 5
            task_wait=$((task_wait + 1))
        done
        task_status=0
        syspatch > "$task_private/patch-install.log" 2>&1 || task_status=$?
        # syspatch(8): status 2 means no additional patch was installed.
        [ "$task_status" -eq 0 ] || [ "$task_status" -eq 2 ] || {
            cat "$task_private/patch-install.log" >&2; exit 1;
        }
        echo 'Installing native Python/Git test tools and retaining package archives.'
        PKG_CACHE="$task_private/packages" pkg_add python%3.13 git > "$task_private/packages.log" 2>&1 || {
            cat "$task_private/packages.log" >&2; exit 1;
        }
        command -v python3.13 > /dev/null || { cat "$task_private/packages.log" >&2; exit 1; }
        ;;
    *) exit 1 ;;
esac
if [ "$(uname -s)" = FreeBSD ]; then
    command -v python3.14 > /dev/null
fi
echo 'Native patch/package preparation succeeded; reboot required before tests.'

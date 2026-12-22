#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
task_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
task_go="$task_root/.tools/go/bin/go"
if [ ! -x "$task_go" ]; then
    echo 'Run make go-tools (or make go-toolchain on a BSD VM) first.' >&2
    exit 1
fi
# Resolve the cache link and keep capacity diagnostics out of Go version and JSON output.
task_output=$(cd -- "$task_root/.tools" && pwd -P)
PYTHONDONTWRITEBYTECODE=1 python3 "$task_root/tools/storage-preflight.py" --output "$task_output" >&2
task_version=$(cat "$task_root/.go-version")
case $("$task_go" version) in
    "go version go$task_version "*) ;;
    *) echo 'Go toolchain does not match .go-version.' >&2; exit 1 ;;
esac
export PATH="$task_root/.tools/go/bin:$task_root/.tools/bin:$PATH"
export GOTOOLCHAIN=local GOENV=off GOWORK=off
export GOMAXPROCS=4
export GOFLAGS=-mod=readonly
export STATICCHECK_CACHE="$task_root/.tools/staticcheck-cache"
export GOCACHE="$task_root/.tools/go-build-cache"
export GOMODCACHE="$task_root/.tools/go-mod-cache"
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
if [ "${1:-}" = run-tool ]; then
    shift
    task_program=$1
    shift
    case "$task_program" in staticcheck|govulncheck|gosec) ;; *) exit 1 ;; esac
    exec "$task_root/.tools/bin/$task_program" "$@"
fi
exec "$task_go" "$@"

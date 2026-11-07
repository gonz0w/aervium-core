#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
task_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
task_go="$task_root/.tools/go/bin/go"
task_version=$(cat "$task_root/.go-version")
if [ ! -x "$task_go" ]; then
    echo 'Run make go-toolchain first.' >&2
    exit 1
fi
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOMAXPROCS=2 GOFLAGS=-mod=readonly
export GOPROXY=off GOSUMDB=off
export GOCACHE="$task_root/.tools/go-build-cache"
export GOMODCACHE="$task_root/.tools/go-mod-cache"
case $("$task_go" version) in
    "go version go$task_version "*) ;;
    *) echo 'Go toolchain does not match .go-version.' >&2; exit 1 ;;
esac
exec "$task_go" "$@"

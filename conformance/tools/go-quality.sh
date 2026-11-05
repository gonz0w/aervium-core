#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
sh tools/go-checks.sh
sh tools/go.sh test ./... -count=1
# Preserve all compiled cases/seeds with bounded batches; no path selection.
python3 tools/go-race-full.py
sh tools/go.sh test ./internal/probe -run '^$' -fuzz '^FuzzUniqueJSON$' -fuzztime=10s -parallel=4
sh tools/go.sh test ./internal/probe -run '^$' -fuzz '^FuzzQueryErrorEnvelope$' -fuzztime=30s -parallel=4
sh tools/go.sh test ./internal/probe -run '^$' -fuzz '^FuzzQuerySuccessEnvelope$' -fuzztime=30s -parallel=4
for task_target in 'freebsd amd64' 'freebsd arm64' 'openbsd amd64'; do
    GOOS="${task_target%% *}" GOARCH="${task_target#* }" CGO_ENABLED=0 sh tools/go.sh build ./...
done
make go-build

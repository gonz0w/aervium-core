#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
task_unformatted=$(find cmd internal -name '*.go' -exec .tools/go/bin/gofmt -l {} +)
if [ -n "$task_unformatted" ]; then
    printf 'Run gofmt on:\n%s\n' "$task_unformatted" >&2
    exit 1
fi
sh tools/go.sh mod verify
sh tools/go.sh vet ./...
sh tools/go.sh test ./... -count=1
sh tools/go.sh test -race ./... -count=1
sh tools/go.sh run-tool staticcheck ./...
sh tools/go.sh run-tool govulncheck ./...
sh tools/go.sh run-tool gosec -quiet ./cmd/... ./internal/...
for task_fuzz in 'internal/policy FuzzPolicy' 'internal/policy FuzzTrust' 'internal/policy FuzzResourceARN' 'internal/identity FuzzMarker' 'internal/sigv4 FuzzAuthorization' 'internal/sigv4 FuzzCanonicalQuery' 'internal/queryapi FuzzQueryDecode' 'internal/queryapi FuzzXMLResponses'; do
    sh tools/go.sh test "./${task_fuzz%% *}" -run '^$' -fuzz "^${task_fuzz#* }$" -fuzztime=30s -parallel=4
done
for task_target in 'freebsd amd64' 'freebsd arm64' 'openbsd amd64'; do
    GOOS="${task_target%% *}" GOARCH="${task_target#* }" CGO_ENABLED=0 sh tools/go.sh build ./...
done
make go-build

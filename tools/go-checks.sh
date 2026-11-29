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
sh tools/go.sh build ./...
sh tools/go.sh run-tool staticcheck ./...
sh tools/go.sh run-tool govulncheck ./...
sh tools/go.sh run-tool gosec -quiet ./cmd/... ./internal/...
# Host checks do not select FreeBSD-only descriptor/ACL and credential code.
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh vet ./internal/keycustody ./internal/localidentity ./internal/catalogprocess ./internal/installerbinding ./internal/databaseworker
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh run-tool staticcheck ./internal/keycustody ./internal/localidentity ./internal/catalogprocess ./internal/installerbinding ./internal/databaseworker
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh run-tool govulncheck ./internal/keycustody ./internal/localidentity ./internal/catalogprocess ./internal/installerbinding ./internal/databaseworker
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh run-tool gosec -quiet ./internal/keycustody ./internal/localidentity ./internal/catalogprocess ./internal/installerbinding ./internal/databaseworker

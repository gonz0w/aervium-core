#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
sh tools/go-checks.sh
sh tools/go.sh test ./... -count=1
sh tools/go.sh test -race ./... -count=1
for task_fuzz in 'internal/policy FuzzPolicy' 'internal/policy FuzzTrust' 'internal/policy FuzzResourceARN' 'internal/identity FuzzMarker' 'internal/sigv4 FuzzAuthorization' 'internal/sigv4 FuzzCanonicalQuery' 'internal/queryapi FuzzQueryDecode' 'internal/queryapi FuzzXMLResponses' 'internal/secretformat FuzzKeyRing' 'internal/secretformat FuzzEnvelope' 'internal/secretformat FuzzTypedPayload' 'internal/durableconfig FuzzConfig' 'internal/localidentity FuzzInventory' 'internal/localidentity FuzzObservations' 'internal/catalogbytes FuzzCanonicalBytes' 'internal/catalogwire FuzzResponseFrames' 'internal/catalogworker FuzzPrivateFrames' 'internal/operatorprotocol FuzzOperatorProfile' 'internal/operatorprotocol FuzzOperatorRequest' 'internal/operatorprotocol FuzzOperatorSnapshot'; do
    sh tools/go.sh test "./${task_fuzz%% *}" -run '^$' -fuzz "^${task_fuzz#* }$" -fuzztime=30s -parallel=4
done
for task_target in 'freebsd amd64' 'freebsd arm64' 'openbsd amd64'; do
    GOOS="${task_target%% *}" GOARCH="${task_target#* }" CGO_ENABLED=0 sh tools/go.sh build ./...
done
make go-build
.tools/venv/bin/python3 tools/catalog-role-worker.py
.tools/venv/bin/python3 tools/catalog-role-observer.py

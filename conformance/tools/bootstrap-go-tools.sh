#!/bin/sh
# SPDX-License-Identifier: BSD-3-Clause
set -eu
mkdir -p .tools/bin
for task_tool in 'staticcheck honnef.co/go/tools/cmd/staticcheck' 'govulncheck golang.org/x/vuln/cmd/govulncheck' 'gosec github.com/securego/gosec/v2/cmd/gosec'; do
    sh tools/go.sh -C tools/go-tools build -trimpath -o "../../.tools/bin/${task_tool%% *}" "${task_tool#* }"
done

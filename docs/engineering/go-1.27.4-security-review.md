# Go 1.27.4 patch prerequisite — 2026-11-13

Refs [#383](https://github.com/gonz0w/aervium-core/issues/383), blocking template refresh #379.
The unchanged full source gate reported [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859)
in Go 1.27.3: an HTTP/1 MaxBytesReader header race can crash a server.
The official advisory fixes this release branch in 1.27.4. The new patch keeps
all existing targets, module dependencies and execution boundaries.

The official [release metadata](https://go.dev/dl/?mode=json&include=all) supplies
all five archive digests in each component's `tools/go-artifacts.json`. The
unchanged installer verifies the complete downloaded archive before extraction.
The active source/module pins and exact worker/FD/packet toolchain bindings use
1.27.4. This does not authorize or execute a native measurement. Prior 1.27.3
review records and observed results remain historical, not acceptance for 1.27.4.

Required acceptance: independent source/checksum review, existing source and
measurement-fixture tests, and the normal full three-component portable gate.
Target OS, native, performance, release and deployment qualification are separate.

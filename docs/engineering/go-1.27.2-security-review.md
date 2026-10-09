# Go 1.27.2 security patch — 2026-10-08

The selected Go 1.27.1 build failed Core's required vulnerability scan after the
October 8 standard-library advisory publication. Adopt the official Go 1.27.2
patch for runtime and development-tool builds before personal candidate testing.
This changes the supported patch level, not the M1 operation/API scope or the
third-party module graph. Go retains its BSD-3-Clause license.

The [official release history](https://go.dev/doc/devel/release#go1.27.2) records
security fixes in the Go command, TLS, HTTP, text protocol, template and OS code.
The scan's seven IDs include platform-specific findings; symbol reachability is
not evidence that every issue is exploitable through this loopback fixture.
Each official advisory below identifies 1.27.2 as a fixed version:

- [GO-2026-6603](https://pkg.go.dev/vuln/GO-2026-6603): HTTP/2 server memory exhaustion due to Trailer headers in net/http.
- [GO-2026-6604](https://pkg.go.dev/vuln/GO-2026-6604): Root.Mkdir(All) can follow junctions out of the root on Windows in os.
- [GO-2026-6607](https://pkg.go.dev/vuln/GO-2026-6607): Reject malformed ECH outer extension references in crypto/tls.
- [GO-2026-6611](https://pkg.go.dev/vuln/GO-2026-6611): Excessive CPU consumption from repeated initial window changes in net/http.
- [GO-2026-6612](https://pkg.go.dev/vuln/GO-2026-6612): Double flow control refund on HTTP/2 server streams in net/http.
- [GO-2026-6613](https://pkg.go.dev/vuln/GO-2026-6613): HTTP/1 server connection desynchronization after 2xx CONNECT response in net/http.
- [GO-2026-6617](https://pkg.go.dev/vuln/GO-2026-6617): HTTP/2 server crash due to HPACK encoder race in net/http.

## Pins and validation boundary

The five Darwin arm64, FreeBSD amd64/arm64, Linux amd64 and OpenBSD amd64 archive
URLs and SHA-256 pins come from the [official download feed](https://go.dev/dl/?mode=json).
Host bootstrap verifies the actual downloaded archive before extraction. Other
platform pins are metadata review until their artifacts are downloaded and
qualified; a BSD cross-build is not a native runtime pass.

Update `.go-version`, both Go module minimum versions and `tools/go-artifacts.json`
together in Core and Conformance. Runtime/development module requirements and
all existing module sums stay unchanged. Rebuild analyzers with the patched
compiler. Required CI and a fresh local SDK/operator check must pass; earlier
Go 1.27.1 execution remains historical and does not qualify this patched build.

The separate Core certificate correction must follow this patched baseline.
Keeping the security-only Core revision separate provides a reviewed earlier
product for future same-toolchain upgrade/rollback qualification. Old evidence
and the older upgrade baseline are not silently rewritten.

Final native/client/fuzz/artifact qualification and personal maintainer testing
remain open. AWS work and dedicated native AMD64 performance stay deferred.
This review records no new native execution, AWS equivalence or M1/C1/C2 closure.
Restoring the vulnerable toolchain is not an acceptable release workaround;
address any patch regression through a reviewed correction.

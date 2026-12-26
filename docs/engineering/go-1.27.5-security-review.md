# Go 1.27.5 patch for combined verification

The [Core verification job](https://github.com/gonz0w/aervium-core/actions/runs/49130780077/job/151133103682)
stopped at govulncheck with the previous Go 1.27.4 pin. The Go project lists
[GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052) and
[GO-2026-7038](https://pkg.go.dev/vuln/GO-2026-7038) as fixed in
[Go 1.27.5](https://go.dev/doc/devel/release#go1.27.5).
[Issue #405](https://github.com/gonz0w/aervium-core/issues/405) tracks acceptance.

Core, Console and Conformance use the same five archive URLs and SHA-256
values from the [Go release list](https://go.dev/dl/#go1.27.5).
The existing installer must verify each archive before extraction. The module
pins and the worker, observer, packet and file descriptor checks require the
same patch. Keep the current targets, dependency versions and scanner settings.

## Evidence boundary

The signed [earlier file descriptor candidate](https://github.com/gonz0w/aervium-core/blob/254344db9fb54d1be67597ada92462b31c5fe3d4/docs/milestones/M2-bootstrap-control-plane/native-fd-measurement-candidate-v1.json)
and older packet evidence retain their original inputs. The new checks reject
the earlier compiler. Before a new measurement, review the changed inputs,
reproduce the build twice in fresh caches, and review a new signed candidate
under the existing measurement plan. Keep previous results with their original
revisions.

Source review checks the metadata and synthetic profiles. Archive verification,
combined full checks and any native qualification require their own execution
evidence. A source review grants no execution or release authority.

The [December 26 build record](../testing/M2-fd-source-review-2026-12-26.md)
compares both fresh builds and identifies the outstanding native checks.

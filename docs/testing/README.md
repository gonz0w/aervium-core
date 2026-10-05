# Testing

Core service TDDs and test environment details live here. Black-box AWS compatibility implementation belongs in `bsdcloud-conformance`.

The [role pagination native refresh](M1-role-pagination-native-evidence-2026-10-04.md) and
[aggregate verification summary](M1-role-pagination-native-evidence-2026-10-04.json) record the
latest maintainer-merged pair, including complete ListRoles pages and controlled
replacement. All 788 client/operator cases per OS, component tests and FreeBSD
Core race checks pass. Final release acceptance remains separate. The
[earlier 2026-10-04 checkpoint](M1-native-evidence-2026-10-04.md) retains its older sources.
The [2026-10-03 record](M1-native-evidence-2026-10-03.md) preserves
its historical candidates and narrower assertion coverage.

The [2026-10-04 eleven-target fuzz checkpoint](M1-release-fuzz-evidence-2026-10-04.md)
and [aggregate JSON](M1-release-fuzz-evidence-2026-10-04.json) record all eight
Core and three Conformance targets passing in one fresh-cache sequential run,
with 368,727,058 executions. Exact sources, observed mutation duration and
independent source/toolchain/log/corpus checks are recorded; final release
acceptance remains separate.

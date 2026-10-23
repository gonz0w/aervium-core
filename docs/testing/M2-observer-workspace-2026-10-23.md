# Observer workspace closure and remaining analysis finding

Source continuation of [Core #316](https://github.com/gonz0w/aervium-core/issues/316)
in [PR #318](https://github.com/gonz0w/aervium-core/pull/318). The isolated observer
workspace already copies the new FULL controller production closure. Its older
explicit test inventory omitted the corresponding FULL tests, so Staticcheck
reported their private helpers as unused in that workspace.

The existing builder now also copies seven existing catalogprocess FULL tests
and their invented-public catalog fixture. Both existing ordinary and race test
selections include `TestFull`. FreeBSD-specific tests remain build-tagged and
compile-only on this Mac. No scanner, suppression, runtime path, accepted input,
deadline, credential or native admission changes.

## Actual checks and open gate

Portable CI at source `2d283d564584e08ea00539b5e37abb45f9325b75` passed its main
ordinary/race suites, twenty bounded fuzz targets and BSD cross-builds, then
failed the isolated observer Staticcheck step. The required hygiene check failed;
partial results do not permit merge.

Focused validation of this workspace correction passed its ordinary/race tests,
host analysis and advisory scan, and FreeBSD Staticcheck. It then reported four
Gosec G702 findings on the four fixed `exec.Command` calls in
`internal/catalogprocess/root_process_freebsd_amd64.go`. The existing peer enum
and positive original deadline guards remain enforced. The deadline is encoded
with `strconv.FormatInt`, and each fixed executable receives separate arguments
without a shell. Those facts explain the bounded argument contract; they do not
replace the failing required scanner.

An attempted literal-peer projection did not resolve the isolated finding and
was removed. Its failed output remains retained locally. No G702 annotation,
scanner exclusion, policy change or alternative launch interface is adopted by
this source correction. Resolve that exact analysis finding before another full
required CI run; do not claim the observer pipeline or current candidate is green.

The approved temporary runner exited normally, its original owned group was
observed empty and its sole Wait completed. Historical UNKNOWN evidence remains
unchanged. The FD pin still refuses changed source, native cases remain NOT_RUN,
the expected native catalog and baseline remain null, and durable activation
continues to refuse. No native database, VM or product installation ran.

# Observer workspace closure and remaining analysis finding

Source continuation of [Core #316](https://github.com/gonz0w/aervium-core/issues/316)
in [PR #318](https://github.com/gonz0w/aervium-core/pull/318). The isolated observer
workspace already copies the new FULL controller production closure. Its older
explicit test inventory omitted the corresponding FULL tests, so Staticcheck
reported their private helpers as unused in that workspace.

The existing builder now also copies seven existing catalogprocess FULL tests
and their invented-public catalog fixture. Both existing ordinary and race test
selections include `TestFull`. FreeBSD-specific tests remain build-tagged and
compile-only on this Mac. That workspace correction changed no scanner,
suppression, runtime path, accepted input, deadline, credential or native admission.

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
was removed. Its failed output remains retained locally. At checkpoint
`5dbef8d1d0a65205833ca3113fd37636af89f768`, no G702 annotation, scanner exclusion,
policy change or alternative launch interface was adopted. That checkpoint's
observer pipeline remained failed; its partial results did not permit merge.

## Reviewed G702 disposition

Independent source review identifies four bounded-argument false positives:

| Profile / kind | Fixed executable |
| --- | --- |
| Role / owner | `/usr/local/libexec/aervium-schema-role-owner-v1` |
| Role / observer | `/usr/local/libexec/aervium-schema-role-observer-v1` |
| Full / owner | `/usr/local/libexec/aervium-schema-full-owner-v1` |
| Full / observer | `/usr/local/libexec/aervium-schema-full-observer-v1` |

Each call accepts only `runtime` or `migrator` and the original positive Unix-ns
deadline encoded as base-ten int64 text. The original context is live and bounded
to five seconds; a late metadata construction also refuses. Arguments are
separate, the executable is absolute and literal, and no shell or caller-supplied
path is involved. Env is exactly PATH/LANG/LC_ALL and Dir is `/`. Native admission
still requires the matching sealed profile, seventeen held native source records
and captured root identity. UID/GID/groups come from the held seed, fd 3 from the
original route, and exact command/source/root checks run before Start.

Pinned Gosec 2.29.0's command-injection analyzer treats `os.Args`, environment and
buffered input as taint sources, checks all exec.Command arguments and has no
sanitizer for this enum/decimal argument contract. Source review found no command,
shell or option injection in the accepted argument language. Its report does not
identify which variadic argument carried taint; the removed literal-peer experiment
is not evidence of a successful fix.

The four existing command constructions now live in a private metadata-only
factory, with one documented G204/G702 annotation on each actual call. This
adds no scanner-wide exclusion, scanner patch, dependency, launcher interface or
native authority. `TestFullRootHelperCommandContract` exercises all eight valid
profile/kind/peer combinations, exact executable/argv/env/Dir, detached outputs,
absence of process/credential/fd handles, and rejection of foreign kind/peer,
injection bytes, missing/negative/expired/widened deadlines. It runs without Start,
credentials, sockets or native source acquisition, including in the existing
isolated observer `TestFull` selection. Required complete current-head portable
CI remains a separate gate; focused checks do not establish a full pipeline pass.

Focused checks on the corrected copied workspace pass: ordinary and race runs of
the actual command-contract regression, host and FreeBSD/amd64 vet, Staticcheck,
Gosec and source vulnerability analysis, and FreeBSD test cross-compilation.
The crossbuilt binary was never executed. Repository checks, lint and secrets
also pass. No queued full CI, observer aggregate, native collection or database
execution was performed for this disposition. Original failing outputs remain
retained separately from these focused results.

The approved temporary runner exited normally, its original owned group was
observed empty and its sole Wait completed. Historical UNKNOWN evidence remains
unchanged. The FD pin still refuses changed source, native cases remain NOT_RUN,
the expected native catalog and baseline remain null, and durable activation
continues to refuse. No native database, VM or product installation ran.

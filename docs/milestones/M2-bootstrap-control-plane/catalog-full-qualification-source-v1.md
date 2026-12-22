# Full catalog qualification source

This continuation implements a fixed FULL qualification source route. It does
not enable native execution or populate product native expectations.

The distinct private `cmd/catalog-full-worker` calls `rolebackend.RunFull` for
only runtime/migrator peers against the original disposable fixture socket and
database. Exact environment, original at-most-five-second deadline, one original
connection, read-only repeatable-read transaction, remaining-budget timeout
pairs, fixed snapshot checks, positive ROLLBACK and driver/transport cleanup
remain required. The output ready frame requires profile 2. The worker accepts
only `Q` followed by one binary index 0 through 35, then `C` and input EOF. It
cannot accept caller SQL, targets, limits, DSNs or admission flags.

`catalogworker.NewFull`, `FullArrival`, and the original Owner accept this exact
sequence; legacy four-query ready/commands remain distinct. Full session input
uses one 128-KiB line buffer plus 4-KiB read scratch. Pending future-query bytes
refuse the next command; actual child pre-delivery arrival also refuses bytes
before the matching command. Frames are parsed and rows detached before buffers
are reused. The client retains at most 16 MiB of already admitted output.

The full PostgreSQL framer sits below pgx's background reader and accepts only
the fixed startup/control/snapshot/36-query/ROLLBACK response grammar. Fixed
QuerySpecs bind scalar OIDs, names, nullability, field widths and row caps; full
R01 explicitly casts connection_limit to bigint while legacy R01 stays int4.
Candidate caps are 540672 message-body bytes, 16 MiB received, 512 KiB sent and
32768 frames; public JSON caps are 128 KiB/frame, 16 MiB/stream and 32768 frames.
These are engineering refusal bounds, not native row/RSS/timing qualification.
The pure send arithmetic includes all fixed SQL, timeout pairs and startup
allowance; no runtime budget is replenished.

Private full child custody, bootstrap, source/entry/path selection, full root
helper/controller composition, packet endpoints/dialogues and observer admission
share the original guards and cleanup ownership. Each side permits exactly 37
commands and 39 successful packets (one additional terminal slot); full packets
use profile 2 and fixed hexadecimal command labels. Root source reads/target
sealing use distinct `/usr/local/share/aervium-schema-full/` and
`/var/run/aervium-schema-full/` paths. Full bundle format and Go 1.27.5 worker
pin are distinct from historical Go 1.27.2/four-query artifacts. The final root
result validates canonical full metadata only after original helper joins; it
never converts untrusted public metadata into runtime expectations.

The real 36-query invented PUBLIC transcript passes through the actual framed
Session and CollectFull mapper with ordinary instrumentation under its unchanged
4.9-second test wall. Its race-instrumented full run exceeded that wall and is
retained as failed timing evidence. Smaller inspected race tests cover complete
command/phase grammar, strict wire types, malformed/trailing data, large admitted
client output and failure cleanup. Backend tests use only typed PUBLIC bytes,
short writers and refusal before driver configuration; no actual SQL/Connect,
credentials, private crypto, socket, child or native fixture ran.

Prepare a fresh worker module with
`python3 -B tools/catalog-role-worker.py --prepare <fresh-directory>`.
Use Go 1.27.5 with `GOOS=freebsd GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0` and
`go build -C <fresh-directory> -mod=readonly -trimpath -buildvcs=false -o <output> ./cmd/catalog-full-worker`.
The builder inventories the production sources and embedded SQL including
`rfull.sql`. Keep the resulting binaries offline during source checks.

The [controller and peer entries](catalog-full-controller-source-v1.md) and
[worker build records](../../testing/M2-full-catalog-entries-source.md)
cover source and compilation. Native entry, process ownership, loader,
socket, timing and cleanup qualification remain open. The accepted catalog
baseline remains unset and activation stays disabled. Historical four-query
and descriptor candidates retain their original bindings.

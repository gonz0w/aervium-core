# Milestone Research Process

## Objective

Design against what exists **when we build**, not what existed when the program roadmap was written.

## Required research pass

At milestone entry, investigate:

1. Current FreeBSD/OpenBSD releases and relevant base-system behavior.
2. Current upstream status of candidate native OSS dependencies.
3. AWS API model changes and documentation.
4. Current AWS CLI/SDK/Terraform provider behavior.
5. Real deployed compatibility behavior and known edge cases.
6. Prior artifacts from this project: earlier EDDs, TDDs, test failures, postmortems, benchmark results.
7. Security advisories and dependency/license status.
8. Alternatives that may have become viable since initial research.

## Evidence hierarchy

Prefer, in order:

1. primary OS/project documentation and source;
2. official API models/specs;
3. upstream issue trackers/release notes;
4. reproducible tests/benchmarks;
5. real-world operator reports;
6. secondary articles only as supporting context.

## Output

A milestone research folder contains:

- `manifest.md` with pinned versions;
- `findings.md` with concise results;
- `experiments/` notes for spikes;
- links to source artifacts;
- explicit unresolved questions.

Research findings become durable architecture only when adopted by an ADR/EDD.

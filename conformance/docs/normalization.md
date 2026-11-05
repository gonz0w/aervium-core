# Result Normalization

Differential tests must ignore nondeterminism without hiding real semantic differences.

Expected normalization categories include:

- generated resource IDs while preserving format/class;
- request IDs;
- timestamps within documented tolerances;
- ordering only where AWS does not guarantee order;
- account/region identifiers;
- endpoint-specific hostnames/IPs;
- eventual-consistency polling duration within allowed bounds.

Normalization rules are reviewed like code. Never normalize an error/state difference merely to make a test pass.

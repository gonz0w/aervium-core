# Native BSD and lab gates

The manual `BSD foundation smoke` workflow pins FreeBSD 15.1 amd64 and OpenBSD
7.9 amd64 plus reviewed VM action commits. It exercises shell syntax and the
DCO hook only. It does not establish product runtime, bhyve, storage, or HA
correctness. VM packages are installed from the release's current repositories;
this smoke lane is not a hermetic product release build.

Release references:

- [FreeBSD 15.1](https://www.freebsd.org/releases/15.1R/)
- [OpenBSD 7.9](https://www.openbsd.org/79.html)

Before native product tests begin, the active TDD must pin packages, toolchains,
fixtures, and VM images or record their exact retrieved digests.

## E3 lab topology requirement

The minimum single-site functional lab needs an OpenBSD edge role, a FreeBSD
control-plane role, and a hardware-virtualization-capable FreeBSD compute/storage
role. Roles may share suitable physical hosts for functional work; that topology
must not be used to claim independent failure-domain coverage.

HA/fencing validation requires two independent compute hosts, independent storage
ownership/failure paths, redundant edge nodes, and the control-plane quorum
topology selected by the M2/M10 design. Record CPU virtualization support, RAM,
NICs, VLAN/VXLAN/MTU paths, disks/ZFS layout, management access, power/reset paths,
and failure domains before provisioning. No hardware purchase is part of M0.

## Evidence handoff

Lab access remains operator-triggered. Untrusted PRs do not execute on lab hosts
and receive no infrastructure credentials. The release operator checks out the
candidate's full commit SHA, executes the active TDD's approved suite, and records
the suite version, OS/package versions, topology, timestamps, normalized results,
and artifact digests. A trusted status reporter publishes `bsd-lab-gate` against
that exact candidate SHA only after the evidence is reviewed.

Configure that check as required for the relevant milestone/release once the lab
exists and the active TDD defines the suite. It is not a required M0 PR check.

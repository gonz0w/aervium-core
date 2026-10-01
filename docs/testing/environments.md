# Test Environments

## E0 — Developer workstation

Fast local unit/component tests. No expectation of bhyve or production-like network topology.

## E1 — Pull request CI

- repository/static checks;
- Go unit/component tests;
- cross-builds;
- FreeBSD/OpenBSD VM smoke/integration tests that fit QEMU CI limits;
- vulnerability/static security checks.

## E2 — Ephemeral service integration

Disposable FreeBSD/OpenBSD VMs with required native packages/services. Used for database/event/object integrations without contaminating developer machines.

## E3 — BSD Cloud lab

Bare-metal or production-representative environment for:

- bhyve lifecycle;
- ZFS/ZVOL/CTL/HAST;
- physical NIC/VLAN/VXLAN/MTU behavior;
- PF/IPFW/OpenBSD edge failover;
- storage/network fault injection;
- scale/performance;
- upgrades/rollback.

Lab results can report an external required status check for release/milestone PRs.

## E4 — AWS reference account

Disposable, budget-constrained reference environment used only by conformance workflows approved in the TDD. Never run broad destructive or cost-uncapped tests automatically from untrusted pull requests.

## E5 — Release candidate / dogfood

The project hosts its own console/docs/artifacts on the candidate stack. Production-like upgrade and rollback tests occur here before a public release.

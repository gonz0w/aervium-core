# Architecture decisions

Read these records for the reasoning behind the [identity architecture](../architecture/README.md).
Each decision describes the context when it was accepted.

| Decision | Question |
| --- | --- |
| [0001 · Developer identity](0001-m1-developer-identity-slice.md) | Why start with a single account and process-local state? |
| [0002 · Limited M2 entry](0002-m2-limited-entry.md) | Which durable work could start before M1 development acceptance? |
| [0003 · Identity transactions](0003-m2-durable-identity-transactions.md) | How do state and audit commit together? |
| [0004 · Local key custody](0004-m2-local-key-custody.md) | Where does the unattended lab writer get its wrapping key? |
| [0005 · Decision time](0005-m2-durable-time-admission.md) | How does the writer handle clock regression? |

Use zero-padded ADR numbers. Supersede an accepted decision with a new record
so the original reasoning stays available. See the [document lifecycle](../process/document-lifecycle.md).

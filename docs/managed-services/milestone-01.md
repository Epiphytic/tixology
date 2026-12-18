# Managed service contracts

The first milestone defines how a host can identify a resource, check a
command and resume a workflow. The Rust libraries evaluate inputs. The
[local adapters](../../qa/managed-workflows/) exercise the contracts on
SQLite and workerd. This milestone does not install a daemon or enable
remote access.

## Interface and schema review

| Existing Tix behavior | Managed contract | Responsibility of the host |
| --- | --- | --- |
| [Project and node IRIs](../../crates/ontology/README.md) | [Resource identities](README.md) use the same encoding with a separate namespace. | Allocate public IDs. Retain installation and session history after retirement. |
| [Task events, proposals and signed watches](../watches.md) | [Managed events](events.md) have their own cursor for each stream. | Verify authorization. Persist the accepted input and the operation key before an effect. |
| [Signed identity evidence](../../crates/identity/README.md) | [Managed grants](authority.md) bind the recipient, subject, generation and permissions. | Select the trusted issuer, current local policy and operation. Retain revocations. |
| [Ticket workflow pins](../../migrations/0024_workflow_pin_migrations.sql) | [Managed workflow pins](workflows.md) cover the bundle and its children. | Keep old definitions for recovery. Check a snapshot against its original pin. |
| [Workflow artifacts](../../migrations/0020_workflow_artifacts.sql) | [Launch settings](templates.md) use pinned artifact references and a digest of the effective configuration. | Verify the actual bytes and the current policy before use. |

No production schema migration is required for these libraries. Review
the changes since v1.42.0 with `git diff v1.42.0 HEAD -- migrations`.
The existing ticket pin and receipt tables still refer to tickets.
The [claim eligibility session](../../migrations/0127_claim_eligibility_sessions.sql)
still identifies an attestation for a claim. Do not use it to grant control
of a service. The replay fixture creates disposable storage. A production
host must supply its own journal and migration policy.

## Installation lifecycle

```mermaid
stateDiagram-v2
    [*] --> Requested: assign an installation to a host
    Requested --> Running: host observes the start
    Running --> Draining: desired state becomes retired
    Draining --> Retired: host observes the stop
    Retired --> [*]: retain the historical record
```

These labels describe the lifecycle. In the graph, store the desired state
and the last observation separately. A request to retire a running service
does not prove that the process stopped.

## Command lifecycle

```mermaid
flowchart TD
    A[Verify authority and input] --> B{Admission}
    B -->|Denied| C[Leave state unchanged]
    B -->|Duplicate| D[Do not repeat the effect]
    B -->|New| E[Commit intent and checkpoint]
    E --> F[Send the command]
    F -->|Receipt| G[Record the result]
    F -->|Lost response| H[Reconcile the attempt]
    H -->|Effect confirmed| G
    H -->|Absence proved| I[Check authority and deadline again]
    H -->|Unknown| J[Keep the attempt on hold]
```

The workflow evaluator returns an action for a host to perform. Keep the
decision and its evidence together. An approval requires an independent
reviewer. A signed lifecycle command cannot substitute for approval.
The host must authenticate the reviewer and verify the decision evidence
before it supplies an approval input. The evaluation library alone cannot
establish that identity.

## Threat model

| Risk | Control | Remaining trust boundary |
| --- | --- | --- |
| A caller requests a different operation or project. | Check the signed command, required permission, grant chain, resource and generation together. | The host selects the required permission and current policy. |
| An old command arrives after revocation. | Check live authority before returning a duplicate. Restore revocations with the journal. | Protect the stored journal against rollback and replacement. |
| A process stops after dispatch. | Keep the attempt uncertain until an authoritative result or proof of absence arrives. | The external system must supply evidence. A timeout is insufficient. |
| A replacement template changes a running instance. | Check the stored digest and current restrictions. Keep the original workflow bundle. | The host protects trusted pins and verifies referenced bytes. |
| A worker supplies its own approval. | Keep participants and reviewers disjoint. Limit reviewer grants to read operations. | Check the actor outside the evaluator. Keep operator recovery separate. |
| A credential enters a graph or a log. | Use public resource IDs, closed state values and versioned environment references. | An opaque ID can encode arbitrary text. Allocate IDs independently of secret values. Never put a private key or a credential in a reference. |
| An input exhausts local storage. | Bound stream records, template depth, workflow depth and revocations. Stop admission at the relevant limit. | The host limits incoming bytes and retains checkpoints before rollover. |

## Reproduce the checks

Run these commands from a clean checkout with the repository toolchain.
Use a disposable local environment. The parity target runs the ticket
suggestion workflow first. It then runs the managed replay fixture.

```sh
cargo test --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview,governance-signatures,managed-events,managed-authority,managed-workflows,managed-templates
cargo test --locked --manifest-path qa/Cargo.toml --test managed_resources
uv run --with rdflib==7.4.0 --with cryptography make parity
```

The signed replay shares one generated corpus between hosts. It compares
the checkpoints and reports byte for byte. A worker reports a failure,
the service schedules one retry at time 110 and duplicate delivery after
restart produces no second action. A fresh request after revocation fails.
The fixture controls its own trust roots and storage. A production host
must authenticate both independently.

The RDF tests compare running and retired snapshots with the expected
public triples and check the reviewed vocabulary bytes, including comments.
This audit covers the fixtures. Percent encoding is reversible and offers
no protection for secret identifiers.

To include the opt-in heartbeat profile, run the following command.

```sh
cargo test --locked --release --manifest-path qa/Cargo.toml --test managed_resources -- --include-ignored --nocapture
```

On the local Apple Silicon machine, 1,048,576 accepted heartbeats took
25.7 ms with 4 installations and 29.7 ms at the limit of 1,024.
These measurements cover the in-memory projection.

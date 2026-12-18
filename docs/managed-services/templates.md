# Resolve managed launch settings

Use the `managed-templates` feature in the workflow crate to prepare a
launch configuration. This library does not start an agent or retrieve
a credential. The host checks [configure permission](authority.md) before
it accepts a change.

## Choose an identity

| Identity | Intended lifetime |
| --- | --- |
| Permanent | Keep a named agent across assignments. |
| Pooled | Reuse an enrolled identity for successive assignments. |
| Ephemeral | Bind the agent to one assignment. |
| Service | Run a service without a language model. |

A configuration describes a launch. The host must separately enforce
assignment ownership and retire an ephemeral identity when its work ends.
Do not transfer session history or credentials to a new assignment.

## Resolve an exact version

Start with the project settings. Apply the workflow settings, then the
template chain from the oldest parent to the selected version. Apply the
instance settings and the assignment settings last. Use one parent per
template version. Reject a missing parent or a cycle.

The host sets the allowed artifacts and the fields that a lower layer can
change. Later settings cannot lift a host restriction. Check each budget
dimension separately. A smaller time allowance cannot offset an increase
in the token allowance.

Select the runtime, model, plugins and startup artifacts by reference and
digest. Store only versioned references for the environment. Never put
secret values in names, startup data or diagnostic output. The host must
verify artifact bytes and resolve any authorized references at use time.

## Recover a launch

Keep the resolved fields and their source layers. Inspect the source of a
field to explain why it changed. Retain the configuration with its digest.
The digest identifies a specific result. It cannot recover missing bytes
or grant permission to run a command.

Before a later launch, verify the saved configuration and the current host
policy. Stop if the host disallows the configuration. Do not substitute a
newer template version during recovery.

Use `resolve` with the catalog, host policy and request. Archive the bytes
from `canonical_bytes()` and keep the trusted value from `digest()`.
Pass that digest, the archived bytes and the current policy to `reproduce`.
The digest covers the identity, version references, effective settings
and field sources. Reject changes to the bytes, including changes to
the source of a field.

## Limits

| Input | Maximum |
| --- | ---: |
| Identifier | 64 ASCII bytes |
| Template versions in one catalog | 128 |
| Versions in a single inheritance chain | 16 |
| Plugins or environment references in a configuration | 32 each |
| Idle period | 86,400 seconds |
| Canonical snapshot | 65,536 bytes |

Run the contract tests and the capacity measurement from the repository root.

```sh
cargo test --locked --release --manifest-path crates/workflow/Cargo.toml --features managed-templates --test managed_templates -- --include-ignored --nocapture
```

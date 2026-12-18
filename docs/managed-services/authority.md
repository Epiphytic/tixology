# Managed service authority

Enable `managed-authority` in the workflow library for the signed control
contract. This feature checks requests. It does not open a listener,
start a process, enroll a machine or change a Tix grant.

## Establish local trust

The operator selects the project, [resource IRI](README.md), current
generation, trusted issuer and public keys for each role. Load these values
from local policy before you read a request. Do not use an issuer supplied
by the remote client as the trust anchor.

A key identifies a principal. Give the supervisor, worker and reviewer
different keys. Match the authenticated Tix principal to its enrolled key.
Use the current project delegation to restrict access. A managed grant
cannot give the holder a project permission that the holder lacks.
A ticket lease alone does not authorize remote control.

| Permission | Scope of the decision |
| --- | --- |
| Observe | Read resource status. |
| Screen | Read a session screen. |
| Transcript | Read session history. |
| Message | Deliver a message to the named subject. |
| Lifecycle | Request a change to the runtime state. |
| Configure | Request a configuration change. |
| Execute | Request an approved command. |
| Define command | Define a command for later use. |
| Provision | Request capacity for the subject. |
| Delegate | Issue a narrower grant within existing authority. |

Treat each operation separately. For example, status access does not
include transcript access. Keep the reviewer within the read permissions.
A host can deny any operation. It must still validate command arguments,
resource limits and local restrictions before it acts.

## Verify a request

1. Resolve the local policy for the [stream](events.md). Check that the
   project, subject and generation are current.
2. Verify the grant chain from the trusted issuer to the requesting key.
   Check each signature, parent digest, recipient, expiration and revocation.
   Intersect the permissions with the local ceiling at every delegation.
3. Select the required permission from the host operation. Verify the signed request against the final grant and the command
   envelope. The actor must match the requesting key. Check the digest
   against the actual payload. Use Unix milliseconds from the host clock.
4. Check replay before releasing work. Store the authorized intent and its
   operation identity durably before an external action. After a crash,
   reconcile the effect before retrying. See [delivery and recovery](events.md#delivery-and-recovery).

## Distinguish recovery from a live request

A host can rebuild replay state from its own trusted journal. Use the
original acceptance time for an accepted record. Keep the current list
of revocations. Restoring a record cannot grant a new permission.

For a live request, check the current grant even for a duplicate. A revoked
principal must not learn a result by replaying an old message. An authorized
operator can reconcile the recorded effect independently. Never treat a
duplicate as a new instruction to run the command.

## Keep privileged operations separate

A signature proves who signed a typed object. It cannot make an expired
grant valid. Keep the private key in the signer. Never send it in an
envelope. Use the secret provider for a separately authorized secret
operation. Keep recovery under independent operator control. No managed
permission grants access to a signing key, a secret value or a recovery key.

## Limits and verification

Use at most eight grants in a chain and 256 principals in a policy.
Keep up to 4,096 grant revocations. If the revocation set overflows,
suspend admission until the host can enforce all revocations.
A command deadline cannot exceed the final grant deadline.

Use `Authority::from_replay` to restore the stream with its saved
revocation snapshot. A new, empty window loses the earlier operation keys.
Use `Authority::admit` for live commands. Act only on a newly recorded
operation after the host has committed its intent.

Run the denial tests and measure verification at both chain depths.

```sh
cargo test --locked --release --manifest-path crates/workflow/Cargo.toml --features managed-authority --test managed_authority -- --include-ignored --nocapture
```

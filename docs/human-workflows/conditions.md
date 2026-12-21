# Share an opaque human condition

A human-controlled issuer can attest that a condition is satisfied without
sharing the originating task ID, title, project, graph, or reason. The
destination gets the positive result it needs for its own decision. It
keeps its existing local authorization and workflow controls.

## Establish the trust binding

Configure the destination with the approved issuer’s Nostr public key,
the current condition revision, the opaque condition and audience handles,
the single-operation challenge, and the authorized time window. Establish
this configuration through an already authenticated administrative channel.
Where an existing deployment uses federated authentication, use it to
authenticate the administrator or broker that updates this configuration.
A federated credential authenticates the configuration request. The
portable assertion still requires the pinned issuer’s DSSE signature.

Use independent random 32-byte values encoded in lowercase hexadecimal.
The condition subject digest can be the SHA-256 digest of a freshly
generated random seed. Do not derive any handle from a task ID, title,
project name, signer name, or personal reason. Scope the audience to the
destination. Generate a fresh challenge for each intended effect and
retain it while resolving that effect.

Pin all fields from trusted destination policy. Evidence supplied by the
issuer cannot choose its own trusted key, audience, condition, revision,
challenge, or validity window. Keep the issuer signing key under human
control or in its approved signing broker.

## Issue and verify

The Rust API is `tixology_identity::human_condition`. Construct
`Authority` from the configuration and call
`sign_condition(secret, &authority, expires_at, now)` after the issuer
approves. It returns a single-signature DSSE envelope with a typed
in-toto statement. Its payload contains the opaque condition, audience,
challenge, revision, issue time, expiry, and fixed `satisfied` result.
There is no issuer key hint, free-text explanation, or source task field.
A verifier can still associate a proof with the key it trusts, and repeated
opaque handles can link uses of the same condition.

At the destination, call `verify_condition(bytes, &authority, now)`
using the current trusted policy and the server clock. Verification
requires the expected signature and exact condition, audience, challenge
and revision. The issue time must lie within the authorized window.
The signed expiry must fit within that window and is exclusive.
Malformed evidence, wrong bindings, expired assertions and superseded
revisions leave the gate unsatisfied.

## Consume and withdraw

Signature verification is read-only. A verified proof supplies a replay
key derived from the condition, audience and challenge. Multiple
signatures, issuer rotation, and revision changes keep the same replay key
for the same operation. The destination must atomically consume that key
with the protected effect or its durable authorization receipt. Check the
current trust generation and expiry within that transaction. Retain consumed
key tombstones permanently across renewals and rotations. A proof expiry or
authority window end is insufficient because another valid proof for the same
operation can outlive that deadline. Store only the opaque replay key and any
minimal receipt reference needed for recovery. A receipt
lookup can recover a lost response without spending the same challenge
again or running the effect again.

To withdraw authority, disable the condition or issuer in trusted
destination policy. Every replacement, including issuer rotation, must advance the revision
and update the pinned key or scope as needed. Perform withdrawal, replacement, and gate
consumption against the same authority generation so concurrent requests
cannot commit against stale policy. The verifier has no remote revocation
lookup. If the destination cannot determine the current policy or record
atomic consumption, keep the gate unsatisfied. A later withdrawal cannot
undo an effect already committed.

The identity library provides the assertion and verifier. A gate must
supply its own current trust storage and transactional replay protection.

```sh
cargo test --locked --manifest-path crates/identity/Cargo.toml \
  --lib human_condition
```

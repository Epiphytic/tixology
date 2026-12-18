# Recover managed operations on a static host

[Tix](events.md) owns the requested work. A [local SQLite journal](../../crates/agent-journal/)
records what one execution authority accepted and what it knows about
external effects. A caller must keep shared intent, authority and time
current. This crate does not start services or contact Tix.

## Establish storage

Use a private directory on a local Unix filesystem that supports SQLite
WAL and durable synchronization. Give each authority a unique journal
instance ID and generation. Store them and the highest confirmed journal
watermark independently of the database. Use `Journal::create` only for
initial enrollment. Use `Journal::open` with those independent values on
restart. Never replace a missing journal with a new one at startup.

A busy writer can be retried with bounded backoff. For a missing, damaged,
foreign or stale journal, stop dispatch and preserve the directory including
the WAL and shared-memory files. Investigate under independent operator
authority. Opening a valid older copy can lose operations newer than the
external watermark. Reconcile that interval with Tix and the external system
before resuming. File permissions and consistency checks cannot protect
against a compromised host or an attacker who controls the external record.

## Execute one command

1. Obtain current intent, policy, grant chain and a signed command. Derive
   the required permission from the operation. Check arguments and local
   restrictions. Keep credentials outside the envelope and payload. The
   journal retains accepted bytes and times to rebuild the replay window.
2. Call `admit` to persist the command. On duplicate input, inspect its
   current status. Admission alone never authorizes a second dispatch.
3. Call `claim_effect` with live authority and the current time. Only a
   successful new claim allows the caller to perform the effect. The
   committed attempt is already held when the function returns.
4. Bind the external operation to the command identity and attempt. A
   verified terminal result goes through `confirm_effect`. It commits
   the receipt and an outgoing message together.
5. Claim pending delivery with `claim_delivery`. Deduplicate at the
   receiver by message ID. Use `reconcile_delivery` with verified evidence
   to record acknowledgment or definitive absence.

## Restart after interruption

Page through `unfinished_effects` in sequence order, up to 32 commands
at a time. Resume after the last sequence returned. Inspect pending and
held deliveries separately with `next_pending_delivery` and
`next_held_delivery`. Do not treat an empty pending queue as proof
that every effect and delivery completed.

| Durable observation | Safe action |
| --- | --- |
| Pending command at attempt 32 | Preserve the evidence for operator review. The journal refuses further attempts. |
| Pending command below attempt 32 | Recheck Tix intent, obtain signed input and claim with current authority and deadline. |
| Held command | Read the attempt with `held_effect`. Query the external system without dispatching. |
| Confirmed result | Recover the outgoing receipt. Do not execute the command again. |
| Held delivery | Read the attempt with `held_delivery` and check the receiver for the message ID. |
| Missing or inconclusive evidence | Leave the attempt held. Escalate for investigation. |

The trusted host collects evidence before opening a write transaction.
The verifier must authenticate the exact attempt and outcome without I/O.
To accept absence under `reconcile_effect`, prove the prior attempt cannot
still take effect. A timeout, lost response or empty search result alone is
insufficient. The same rule applies to delivery. Keep original evidence
available independently for audit. The journal records its digest.

Bound each stream to 256 records including reserved receipt space. Stop
before exhausting capacity and reconcile outstanding work before changing
generations. Never truncate history to make room. Each effect or delivery
allows at most 32 attempts. Evidence passed to a verifier is limited to
4,096 bytes. Use `exhausted_deliveries` to page through messages that
reached the attempt limit after confirmed absence. Preserve these for
operator review. They cannot be claimed again.

## Reproduce the checks

Run these commands from the repository root on a local Unix host.

```sh
cargo test --locked --manifest-path crates/agent-journal/Cargo.toml
cargo test --release --locked --manifest-path crates/agent-journal/Cargo.toml --test ops profile_lifecycle_p99 -- --ignored --nocapture
```

The crash fixture kills a child process at nine boundaries around intent,
claim, launch, completion, receipt and delivery. The external effect and
receiver are local test doubles. The profile measures five committed
transitions per command, including replay. On an Apple M5 Max with full
synchronization, a run of 16 commands with 512-byte payloads took 21.9 ms
at the median and 24.5 ms at the 99th percentile. For 128 commands with
65,536-byte payloads the median was 44.4 ms and the 99th percentile
was 69.4 ms. That run filled all 256 record slots. These small samples
exclude remote calls. Rerun on the intended host before sizing a deployment.

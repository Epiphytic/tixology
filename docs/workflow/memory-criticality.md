# Memory criticality and session origin

A memory has one criticality level. The available levels are `critical`,
`high`, `medium`, and `low`. The default is `medium`. Memory criticality
does not change ticket priority or grant permission to read the record.

```sh
tix learn record cache-regression "The cache can return stale results." \
  --ticket TASK --criticality critical --new-for 3600
tix learn read cache-regression --json
tix learn confirm cache-regression --expected-sequence 0 --criticality low
```

Choose `--new-for` to mark a published record new for 1 through 86,400
seconds. The server starts that period at publication and caps it at the
existing expiry. A suggestion has no publication time or new status until
approval. If it expires before approval, it cannot become published.
The server does not extend the period when a user reads, confirms, renews,
or retries the record. Retention, scope, replacement, retirement and
explicit permanent lifetime continue to use the memory lifecycle rules.

## Publication and revision

| Field | Meaning |
| --- | --- |
| `published_at` | Server Unix seconds at first publication. A replacement has its own publication time. |
| `meaningful_revision` | Starts at one upon publication. It increases on a criticality or dispute change, a new valid evidence reference, replacement, or retirement. |
| `meaningful_at` | Server Unix seconds of that revision. |
| `new_for`, `new_until`, `new` | Requested publication window, its exclusive deadline, and its current status. Omitted window values are null. |
| `origin_session` | Verified logical session for creation, including creation as a suggestion. It is immutable for the record ID. |
| `revision_session` | Verified session for the current meaningful revision. |
| `last_change_session` | Verified session for the latest successful mutation, including a confirmation that leaves the meaningful revision unchanged. |
| `review.origin_session` | Verified session for suggestion approval or rejection, retained separately. |

A read, failed retry, repeated evidence reference, or lifetime-only edit
does not change meaningful age. A criticality change updates meaningful
revision and time. It does not renew the new period. A replacement inherits its predecessor's
criticality unless you supply `--criticality`. Use `--new-for` to request a
new period for the successor. Scope, author and evidence rules still apply. Historical lifecycle receipts
include the criticality and session stored at each recorded change.

## Logical session setup

Outside the managed signing broker, a supervisor creates one key for each
logical session with `tix learn session`. Capture its standard output privately as
`TIXOLOGY_MEMORY_SESSION` in the environment for that session only. The
output is a scoped capability. Do not print it in logs, put it in command
arguments, or share it with other sessions. The account signing key remains
separate. Store the capability in the supervisor's protected session state
if that session must resume.

The macOS Keychain or Linux Secret Service stores the separate session
signing key. Tix derives the storage lookup from the capability. The
public session key cannot select the stored signing key. Give each new
session its own capability, even when several sessions share a signing
broker, worker, account, ticket, or turn. Reuse the same capability on
resume. After the managed session ends, use `tix learn session --retire` with its
capability to remove the stored key. Retirement does not edit historical origin evidence.

An ordinary read does not load this key or prompt for it. If the
capability is unset, writes retain their normal authorization and record
unknown session origin. If the capability is set and storage is
unavailable, the CLI reports an error. It does not silently discard
attribution. Managed memory-origin storage cannot access the account
signing service. Compatibility callers need no key or new field.

## Proof and compatibility

An authenticated memory mutation can supply `origin_proof` as an inner
Nostr HTTP authentication header. The inner statement signs the method
and the synthetic origin `https://memory-session.tixology.invalid`, with the
exact project route. The payload is canonical JSON for
`[authenticated_principal, operation_body_without_origin_proof]`. The
server verifies possession of the session key and applies the normal
60-second authentication time window. The proof is separate from the
account signature and does not grant access. The server rejects arbitrary
author or session IDs in mutation input. It does not return the proof in a
record or receipt. An expired proof fails before any write. Check the
record or immutable receipt after an uncertain outcome. A later CLI
invocation creates a fresh proof for the same session. Retry with the
same record ID or lifecycle sequence after reconciliation.

Only a verified session comparison can identify a self-originated record
for delivery. Compare the immutable origin and the latest meaningful
revision origin against the verified destination session before applying
any criticality preference. An unknown source provides no session identity.

Schema 118 preserves record IDs, scopes, evidence, expiry, disposition
and retirement. It assigns `medium` to old records and recovers first
publication from the recorded approval time or direct creation time. It
does not assign a new period, a synthetic meaningful edit, or a session to
old records. Both hosts apply the same migration. The signed qualification
rewinds an isolated fixture to schema 117 and checks the resulting record
after the service migrates it forward.

## Verification

Run `cargo test --locked --manifest-path crates/domain/Cargo.toml --lib
knowledge_memory::criticality_tests` for the schema 117 backfill and exact
SQLite clock checks. Run `qa/agent_knowledge_memory_lifecycle.py` with
`--host native --native NATIVE_BINARY` or `--host workerd --worker-config
WRANGLER_CONFIG`, and pass `--signer FIXTURE_SIGNER` for the synthetic
signed-host tests. These tests cover the exact workerd clock boundary,
promotion, demotion, repeated evidence, distinct sessions on the same
account, resumed attribution, invalid proof targets and the migration rewind.

The native profiling fixture `qa/agent_knowledge_memory.py --host native`
measured 12 representative writes and reads at means of 26.99 ms and
56.45 ms. At the documented input limits of 8,192 body bytes, 32 evidence
references, 64 scope selectors and 16 anchors, 12 writes and reads averaged
29.40 ms and 55.94 ms. The fixture uses synthetic signatures and a local
debug-profile SQLite host. It measures the complete signed request, not the
individual memory query.

# Managed events and command receipts

Enable the `managed-events` feature of `tixology-workflow` to use the version 1
contract. The library checks records in memory. A host must supply durable
storage, authorization, a clock and a transport.

## Existing Tix clients

Keep each cursor with the interface that issued it. None of these interfaces
accepts a managed event envelope.

| Interface | What to do after an interruption |
| --- | --- |
| [Task and branch watches](../watches.md) | Subscribe again to the signed `GET /watch` WebSocket. Read the current task status or export the branch. The live messages contain `id`, `path` and `status`. |
| Queue watches | Subscribe with `queue=tasks` or `queue=approvals`. Use the signal to check the signed queue again. A signal does not reserve work. |
| [Phase dispatch](../watches.md#staged-phase-dispatch) | Use the socket as a wake signal. Read signed HTTP pages with the last cursor for this signer and selector. Accept a replacement snapshot on `resync_required`. An empty page can advance the cursor. |
| [Action history](../../crates/cli/src/action_commands.rs) | Read `GET /tasks/ID/actions` in server insertion order. Keep the same optional `run_id`. Pass `next_cursor` as `after` for the next page. These values use 32 lowercase hexadecimal digits. |
| [Suggestions and decisions](../../crates/cli/README.md) | Submit a change to `POST /proposals`. Read `GET /proposals/ID` and the decision history before another write. Approval and rejection require independent checks. |
| [Completion suggestions](../../crates/domain/src/completion_suggestions.rs) | Use the signed ready list to check each candidate. Completion can return up to five suggestions from a scan of up to 128 dependencies. Check `suggestions_truncated`. |
| [Workflow transitions](../../crates/workflow/README.md) | Check receipts on `GET /tasks/ID/workflow`. For a supported retry, send the original input and operation key with fresh authorization. |

The host can filter a dispatch page by permission. Never use differences
between its journal positions to detect missing managed events.

## Version 1

A stream consists of the project scope, a [resource IRI](README.md) and a
generation. Use a separate ordered sequence per stream. A cursor identifies
the stream and the last accepted sequence. Start at zero. The first record
has sequence one.

| Envelope field | Contract |
| --- | --- |
| `version`, `kind` | Use integer 1 and one of `event`, `command` or `receipt`. |
| `stream` | Supply `scope`, `subject` and `generation`. The project in the subject must match the scope. |
| `actor` | Supply the public identity of the sender. Check its grant before admission. |
| `correlation`, `operation_key` | Link related messages with the correlation ID. Keep the operation key for the same effect and its receipt. |
| `sequence`, `cursor` | Repeat the stream and sequence in the cursor. Reject mismatches. |
| `payload_digest` | Use the 32 SHA-256 bytes as a JSON array. Hash the exact payload bytes before decoding them. |
| `expires_at` | Use Unix milliseconds. The deadline is exclusive. |

Use a positive generation. Limit each subject to 1,024 bytes. Limit the
scope, actor, correlation and operation key to 256 visible ASCII bytes each.
The payload limit is 65,536 bytes. For a terminal receipt, hash the lowercase
result word as ASCII bytes without quotes or a line ending.

Reject an unsupported version or unknown field. Keep the original bytes.
A digest alone cannot authenticate a sender.

## Delivery and recovery

1. Check the grant and stream. Validate the record and its payload. Reject
   changed content at a used sequence or a second use of a key for the same
   kind. A duplicate does not authorize another effect.
2. If a sequence is missing, request replay after the last accepted cursor.
   Do not advance across a gap. Persist accepted records, the operation
   index and the cursor together before acknowledging delivery.
3. Record the command intent before sending it. Keep delivery state separate
   from the result. A delivery acknowledgment can arrive before a result.
   Keep the attempt number returned by `send` with each transition.
4. If the response is lost, mark delivery uncertain. Check the authoritative
   effect record. Only proof of absence permits another send before expiry.
   A timeout alone cannot give this proof. On restart, use `restore_sent`
   with the stored attempt number. Reject evidence for an earlier attempt.
5. Check the receipt against the command. Preserve the terminal result
   (`succeeded`, `failed` or `rejected`) for a retry or restart.

A replay window holds up to 4,096 envelopes. Request 1 to 256 per page.
To restore the window, replay trusted records with the original payloads
and acceptance times. An exact duplicate can return its prior status after
expiry. Never dispatch it again.
When the window fills, stop admission. Save the snapshot, retained operation
keys, results and cursor. Reconcile uncertain effects before an authorized
generation change. Keep the prior generation fenced. A new window alone
cannot prevent a repeated effect after a crash.

Run the contract fixtures and capacity measurement from the repository root.

```sh
cargo test --locked --release --manifest-path crates/workflow/Cargo.toml --features managed-events --test managed_events -- --include-ignored --nocapture
```

## Deliver signed task references

Use `/projects/PROJECT/tasks/TASK/managed-events` for a durable feed from
one publisher. A producer explicitly publishes references. Existing ticket
edits and transitions do not automatically enter this feed. Treat references
as hints to read authoritative state. A command reference grants no permission
to execute anything.

Sign each HTTP request as usual. The publisher needs current task read and
write access. Readers need current read access. The service rechecks both
principals on replay. Start with generation 1 and sequence 1.

1. Pass a JSON record to `tixology-sign sign-managed-event` on stdin.
   Supply version 1, project, task, publisher public key, generation,
   sequence, operation_key, expires_at in Unix milliseconds and a reference
   with kind and id. Use one of `eligible_work`, `ticket_edit`, `suggestion`,
   `review`, `comment`, `workflow`, `command`, `response` or `error`.
   The signer computes the reference digest. POST the signed result.
   Save the returned digest and sequence. Retry the exact signed body
   after a lost response. A conflicting write or sequence gap returns 409.
2. Open a signed WebSocket on `/watch?publisher=KEY&generation=1` under
   the feed **before** reading pages. A matching commit sends one
   `{"type":"wake"}`. On wake, timeout or disconnect, subscribe again
   and resume HTTP replay. A revoked reader must obtain fresh access.
3. GET the feed with `?publisher=KEY&generation=1&limit=32`. Omit
   `after` initially. Verify each producer signature and expected scope
   and order, then persist the cursor with the applied state. Continue
   with `&after=CURSOR` while `more` is true. A cursor is scoped to the
   reader, project, task, publisher and generation. It conveys no authority.
4. To retire a processed prefix, sign a complete replacement snapshot via
   `tixology-sign sign-managed-checkpoint`. Include version, project,
   task, publisher, generation, sequence, the corresponding `head_digest`
   and up to 32 distinct current references. POST to `/checkpoint` under
   the feed. This discards bodies through that sequence. On
   `resync_required`, verify the signed checkpoint and replace local state
   before resuming from its cursor. The publisher is responsible for the
   snapshot's completeness.

The service bounds signed bodies at 8,192 bytes and replay at 64 events
per page. It accepts up to 128 streams per project and 256 outstanding
bodies per stream. At capacity, stop on HTTP 429. Checkpoint before
retrying. After 4,096 events, checkpoint the entire generation and
start the next generation at sequence 1. Readers must select the new
generation explicitly. After a 4003 close, GET `/head?publisher=KEY`
under the feed. A reader with live access can discover the current
generation and verify the previous signed snapshot in `prior_checkpoint`.
A 404 conceals missing access. If more than one generation was missed,
reconcile against authoritative state before dispatching any work.

The operator can POST `{"publisher":"KEY","generation":1}` to `/retire`
under a feed with a fully checkpointed generation. Retirement frees a
live slot, keeps the signed snapshot and prevents reuse of the old
generation. For a deleted task or revoked publisher with outstanding
events, retirement archives the stream without dropping its evidence.
Up to 128 such unresolved streams can be archived. Reconcile them
before that separate storage limit is reached.

Run the disposable fixture from the repository root for both hosts.

```sh
for host in sqlite workerd
do
  PYTHONPATH=crates/native/scripts WRANGLER_SEND_METRICS=false \
    uv run --with rdflib==7.4.0 --with cryptography \
    python -B qa/managed_stream.py "$host"
done
cargo test --locked --release --manifest-path crates/domain/Cargo.toml \
  --test authority managed_stream_profile_full_uncheckpointed_window -- --nocapture
```

An Apple M5 Max in-memory SQLite run took 91.020 ms for 256 signed
writes, 348 µs for the refused next write and 382 µs to replay 64 records.
This excludes HTTP and durable storage. The two-host fixture exercises
nine event kinds, process restart, duplicate and out-of-order delivery,
cursor scope, checkpoint recovery and revocation during a subscription.

<a name="watching-task-status"></a>

# Watching tix status

Connect to a project's `GET /watch` WebSocket endpoint with the same Authorization header used for HTTP. Sign the external HTTP(S) URL, including the exact query string, when using Nostr. Use one selector per subscription.

| Query | Events |
| --- | --- |
| `?task=parser` | Status changes for the tix with ID `parser` |
| `?branch=/task/parser/` | Changes at that path and below it |
| `?branch=/task/parser/&status=completed` | Completions in the branch |

The server sends one JSON object per change. Task and branch filters accept `open`, `claimed`, `deferred`, `completed`, `resolved`, `awaiting_review`, `reviewing`, `held` and `accepted`. Use the same values for `tix watch --status`. Queue watches use a separate selector. Open tix can have dependencies or an assignee. Use the ready queue to find work you can claim.

```json
{"id":"csv","path":"/task/parser/csv/","status":"completed"}
```

A branch subscription requires a live read grant covering the branch. Delivery checks the subscriber's current grants. Failed transactions produce no event. A lease expiring can produce an open event without another client request.

Reconnect by opening a new subscription, then call `GET /tasks/{id}/status` for the current state of each tix you follow. The socket streams live changes. Consumers that lose their connection should refresh before acting on cached state.

Creating a tix emits an `open` event. If a matching change arrives after the read grant expires or is revoked, the server closes the socket with code 4003. A native subscriber that falls behind its bounded queue receives 4013 and should reconnect and refresh. For a disconnected branch subscription, export the branch again to discover newly created tix, then refresh their statuses.

The native host permits 64 simultaneous watchers per project and returns HTTP 429 at capacity. Disconnecting frees a slot.

Queue workers subscribe to `/watch?queue=tasks` and reviewers subscribe to `/watch?queue=approvals`. Use `tix next-task --wait` or `tix approvals list --wait` for a single result. Each client checks again after subscribing and reconnecting. Approval notifications contain only `{"status":"approvals"}`. Fetch the pending queue to see what the current signer can review. Each decision runs a fresh authorization and version check. Inspect an outcome by proposal ID, or query `GET /history/proposals/outcomes` for the scoped audit.

## Staged phase dispatch

On a workflow preview host with a phase schedule, use the same stage, phase,
and optional task selector for listing, claiming, and watching.

```sh
tix ready --stage build --phase release
tix claim-next --stage build --phase release --task parser --wait --operation-key release-parser
tix watch --stage review --phase release --cursor "$CURSOR"
```

The stages are `build`, `review`, and `integration`. A review item gives its
exact ontology or technical role in `claim_role`. A signed ready request returns
the phase scheduler's ranked and scoped `tasks`, the signer's live matching
leases in `live`, and scoped `expiry_alerts`. Work revisions, digests, and
operation witnesses come from signed workflow status. Lease expiration times are
UTC epoch microseconds.

A staged claim selects and reserves from that same queue in one project
transaction. The result gives `task_id`, `stage`, `role`, `workflow_digest`,
`work_revision`, `lease`, and `resumed`. If an eligible matching lease for this
signer is already live, dispatch returns it without extending it. Without
`--wait`, an empty queue returns a null task ID and lease. Reuse the operation key
and exact parameters after an uncertain result. A resumed result also saves
the exact observed lease receipt, so retrying the key never acquires another
lease after expiry. Use an independent role signer.
Staged claim receipts use role leases and do not produce a generic task turn
binding. Gated integration requires an exact task and fresh
`--provider-observation FILE` in the existing integration claim JSON format.

When an eligible staged claim cannot take a slot, its signed poll records
demand for that candidate for at most 60 seconds, bounded by the credential's
expiry or the signed request's validity deadline.
If a worker would take the last shared slot, the claim transaction checks up to
64 older demand records in other stages. It yields to an aged candidate that
still has the exact current grant and step and can acquire the shared slot.
The response is the usual empty claim response. A listener can refresh demand by
polling with its stage and phase even when the ready list is empty. A read-only
watch, idle heartbeat with no eligible task, or integration awaiting provider
observation creates no reservation. Capacity remains available to unrelated
phases. Approval and reopening of task coverage, changes to either participant's
revision, and the covering task's closeout wake the covered task's scoped queue. Direct named lease endpoints still enforce capacity and retry limits.

The CLI uses a live WebSocket as a wake signal and signed HTTP to retrieve
durable updates. Watch stdout carries one JSON object per line.

| Frame type | Fields |
| --- | --- |
| `snapshot` | `cursor`, `tasks`, `live`, and `expiry_alerts` |
| `replay` | `cursor`, ordered `events`, and `more` |
| `resync_required` | A replacement `cursor`, `tasks`, `live`, and `expiry_alerts` |

Keep the last cursor for each origin, project, signer and selector. Retry with
`--cursor` after restarting a listener. The host checks the signer's current
authority and task membership for every page. A page examines at most 64
journal positions and omits events outside the selected stage or current
read scope. Empty pages can advance the cursor. Replay is available from the
latest 2,048 journal positions. Older positions and positions ahead of the
stored journal receive an explicit resync snapshot. Recovery does not delete
the durable workflow receipt journal.

Workflow notifications wake listeners only after commit. The CLI also
refreshes periodically for changes in eligibility, such as a lease expiring
without a new role event. Read ready again before acting on a wake. The
legacy task and branch watches keep their existing format and reconnect
behavior.

Use signed `POST /tasks/{id}/workflow/dispatch-repair` to record a failed
dispatch. It accepts `reason`, `workflow_digest`, `work_revision`, the full
`role` IRI, `lease_event_id`, `lease_generation`, and `operation_key`.
The exact lease holder must still have task read and the lease's role grant.
The current pin, work revision, and last role generation must still match.
Use `worker_exited`, `artifact_delivery_failed`, or `stale_workflow_step`
for a live lease and `expired` or `expiry_limit` for a naturally expired
lease that has not been retired or superseded. Reporting does not advance the
workflow or grant write access. An exact retry with the same operation key
returns the original receipt while task read access and the original role
grant still apply, including after a replacement lease.

Signed `GET /tasks/{id}/workflow/dispatch-repair` returns `repairs` and
`truncated` to task readers. The latest 64 receipts include the reason,
signer, timestamp, and exact lease witness.

## Release a task lease

The owner of an ordinary unfinished task lease can release it with
`tix release TICKET_ID --revision WORK_REVISION`. Use the original signer
and turn binding. With an explicit token file, also supply
`--generation LEASE_GENERATION`. Pass `--token-file -` to read the token
from standard input. Use the acknowledged work revision from the claim or
its latest acknowledgment.

Use the review handoff when a claim review controls the lease. Ordinary
release leaves the ticket open and preserves its assignee and any pending
revision. It stops the current lease and publishes the ordinary task watch
update. An eligible worker can claim the ticket again under the existing
assignment and queue rules.

Retry with the same signer, revision, generation and operation ID if the
response is lost. The CLI uses the generation as the operation ID unless
`--operation-id` is supplied. It removes the matching local lease credential
after verifying the receipt. For direct API use, submit `token`,
`claim_id`, `generation`, `revision` and `operation_id` to signed
`POST /tasks/{ticket}/release`. Use signed
`GET /tasks/{ticket}/release/{operation_id}` to recover the token-free
receipt as the original signer.

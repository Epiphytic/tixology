# Scoped agent conversations

Conversation history lives in the deployment ledger. A thread belongs to one
deployment origin, authority generation, human account, and agent. Each human
chooses a client ID independently. A thread carries either a private personal
context or exactly one project and branch. A new login can resume the existing
history after the account and signer pass current authorization.

## Human API

Sign each POST with the account key or an eligible enrolled device and include
the active passkey login cookie. Routes below are relative to
`/v1/passkeys/conversations`.

| Route | Request and result |
| --- | --- |
| `/open` | `id`, `agent`, `retention_seconds` and optional paired `project` and `scope`. An exact retry returns the existing thread. |
| `/{thread}/info` | An empty object. Returns the thread context, expiry and stream position. |
| `/{thread}/messages` | `id` and `text`. Returns the assigned sequence. |
| `/{thread}/events` | `after` and optional `limit`. Returns ordered events, a continuation cursor and `more`. Use `after: 0` to start polling. |
| `/{thread}/prune` | `through`. Removes event bodies through that sequence. The response identifies the retained cursor. |
| `/{thread}/cancel` | An empty object. Stops new messages, deliveries, replies and actions. Retained history remains readable until expiry. |
| `/{thread}/delete` | An empty object. Erases conversation bodies and releases the retained slot. |
| `/{thread}/actions` | `id` and a typed `action`. Returns the canonical action digest, expiry and approval state. |
| `/{thread}/actions/{action}/approve` | `digest`. Confirms the exact pending intent before its expiry. |

Poll with a fresh signature. Polling does not consume a write audit slot. An
expired thread returns HTTP 410. A cursor within a pruned range returns HTTP 410
with `resume_after`. Replaying a retained message ID with the same text returns
its original sequence. A conflicting reuse returns HTTP 409.

Retention can be set from one minute through thirty days. Successful thread
open operations purge content for up to eight expired threads, including event
bodies, intent bodies and replay receipts. They preserve private tombstones.
The inventory allows 64 active threads and up to 128 retained threads,
including cancelled threads. Expiry and deletion reclaim retained slots. The
account signer can still cancel, prune or delete after losing access to the
project. An enrolled device must retain read access to the conversation's
project branch. Pruning after access loss returns only an acknowledgement. Each thread permits
4,096 events and 64 typed action intents. Event pages contain up to 64 events
and each visible message is up to 8 KiB within the 16 KiB request envelope.

## Worker API

Reserve a bounded worker run with `conversation` and `message` in
`POST /v1/deployment/agent-runs/reserve`. Both IDs are required as a pair. This
also requires the exact reviewed worker session, project, listener and request
ID. For a personal thread, the run's project must be the human's authorized
private home. The queue persists only the opaque thread and message IDs.
A successful or uncertain run prevents reserving the same message under a
fresh request ID. Resolve uncertainty before submitting a new message.

After dispatch the exact worker signs `POST /{thread}/deliver` with an object
containing `binding`, `request` and `message`. The run binding contains
`run`, `epoch`, `session` and `project`. To append a visible reply, sign
`POST /{thread}/agent-events` with the previous delivery object under
`delivery` and include a stable reply `id` and bounded `text`. These
endpoints accept the worker signature independently of the human cookie. They
recheck the human's original login and effective authorization on every call.
They confirm the dispatched request and epoch and authorize the current thread
and message in the same deployment transaction as the prompt read or reply
append. The event records the worker, run and epoch. Send only user-visible,
final replies through this endpoint. The API has no field for private
reasoning, environment variables, tool transcripts or secret inputs.

## Local listener delivery

Prepare and approve the local worker as described in the
[listener setup](human-listener.md). Use the reviewed project or the private
home for a personal thread. Supply the stable IDs from the human message
submission.

```sh
tix human-listener --root "$listener" run --worker "$worker" --session "$session" \
  --project "$project" --request "$request" --conversation "$thread" --message "$message"
```

The listener dispatches the reserved run and fetches the authorized prompt
with the worker key. Its sandboxed adapter receives the prompt on standard
input. For conversation runs, the adapter writes a single JSON object with a
`text` field containing the final visible reply. The listener publishes that
reply under the exact run and message binding, then reports the run outcome.
The command returns the reply event ID and sequence. Exact retries reuse the
confirmed local receipt, which contains only the event reference.

The listener sends prompts through an anonymous pipe and captures adapter
output in an unlinked file. Before dispatch it records an intent to recover the
run if the listener stops. On startup and periodic cleanup, it verifies the
adapter has exited, erases its workspace and retires the exact run. Cleanup
works after the thread is deleted, cancelled, pruned or expired. The
interrupted dispatch stays recorded as uncertain, and another message can
acquire the released scope.

## Typed project actions

The supported action kinds are `read_ticket`, `read_ontology`,
`edit_ticket_title`, and `propose_ontology_patch`. Reads accept a node
`id`. The title edit accepts a node `id`, `expected_version` and `title`.
An ontology patch accepts `destination`, `source`, `expected_version`,
`add` and `retract`. Mutations need an exact digest approval and a run
reserved with `write: true`. The deployment rechecks the approving device
and its current write scope before execution. The intent expires after at most
ten minutes.

The admitted worker signs
`POST /projects/{project}/agent-session/{session}/conversations/{thread}/actions/{action}`
with `delivery` and the action `digest`. The deployment checks the exact run,
project, session, thread, branch, action digest and expiry. The project
transaction checks the actual affected paths and current project authority.
Results preserve source project, node ID and path or the ontology proposal ID.
The mutation and its result receipt commit together. A permitted retry returns
the original receipt after independently checking current permissions. An
ontology patch enters the existing ontology proposal review workflow and
requires its ordinary project approval before application. Ticket mutations
use the ordinary ticket update policy and expected version check.

## Local verification

```sh
export PYTHONPATH="$PWD/crates/native/scripts"
export TIX_CONVERSATIONS=1
uv run --no-project --with playwright==1.66.1 python -B qa/iam_agent_sessions.py --host sqlite --profile
uv run --no-project --with playwright==1.66.1 python -B qa/iam_agent_sessions.py --host workerd --profile
```

Build the CLI with `cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix`.
Add `--conversation-cli /absolute/path/to/target/debug/tix` to either fixture
command to run the signed prompt through the local sandbox and verify reply
delivery, an exact retry, and listener recovery after a forced stop. The fixture
covers deletion, cancellation, pruning and an actual 60-second expiry.

The signed fixture writes 31 follow-up messages and checks paging, pruning,
ownership isolation, grant withdrawal, logout and reconnect. It also checks
delivery before dispatch, worker and message mismatches, reply replay, approved
title edits with stable receipts, and cancellation. The fixture also covers the
retained inventory limit, revoked approval devices, duplicate terminal
requests and personal delivery bound to the private home. On the local development
host, writing and paging the messages took 0.501 seconds on Native SQLite and
0.384 seconds on workerd.

## Conversation attachments

A signed human conversation request can attach a finalized catalog artifact
without creating or editing a ticket. Use the same artifact ID when separately
attaching it to a ticket or ontology revision.

| Signed POST under `/v1/passkeys/conversations/{conversation}` | JSON body |
| --- | --- |
| `/attachments/attach` | `{"id":"report","source_project":"work","artifact":"0123456789abcdef0123456789abcdef","message":"request-1"}` |
| `/attachments/list` | `{}` |
| `/attachments/report/inspect` | `{}` |
| `/attachments/report/detach` | `{}` |
| `/attachments/report/reconcile` | `{"source_project":"work","artifact":"0123456789abcdef0123456789abcdef"}` |

The optional `message` binds the attachment to an existing message.
Pruning the message detaches its attachments. Attach and list recheck current
conversation and source permissions, including the enrolled signing device
when present. URL records are inert and the server never fetches them. The
attachment stores the verified digest and its own revision. Model access
starts off and needs the separate exact-turn grant.

A caller with source read access can attach a read-only reference. Only
callers who also hold source write access can reserve source retention.
Read-only references become unavailable when the source expires. A failed
or interrupted prepare is fenced after 30 seconds. Retry the identical attach
while preparation is live, or reconcile to close an uncertain attempt. A
tombstoned ID requires a fresh ID for the next attachment.

Detach commits in the conversation before the source release. Deleting or
expiring the conversation detaches every active attachment. The deployment
timer retries release without deleting the shared source object or other
links. If the attachment is already detached, repeating detach returns its
recorded result.

### Delegate attachment-only access to a project signer

Send a signed request from the current passkey login to
`POST /v1/passkeys/conversations/{thread}/attachment-delegations/issue`.

```json
{
  "id": "0123456789abcdef0123456789abcdef",
  "recipient": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "ttl_seconds": 120,
  "attachments": ["report"]
}
```

Use the human account's signer, the conversation agent's live owner key, or a
separate signer explicitly named in a live `converse` grant for that exact
agent. Project-role grants and `discover` grants cannot authorize a recipient.
An independent recipient must use its own principal, separate from login
devices, session workers, and listener pairings. A personal conversation only
supports the owner's signer and
resolves to that person's private home project. The recipient needs its own
project catalog permissions. The response contains `id`,
`project`, and `expires_at`. A delegation lasts at most five minutes and
ends earlier when the issuing login or conversation expires. Sign out or
call `POST /v1/passkeys/conversations/{thread}/attachment-delegations/{id}/revoke`
with `{}` to close access. Closing a delegation leaves the conversation's
attachments under the human owner's control.

The recipient uses its ordinary project signer and supplies no passkey cookie.
Sign these POST requests under `/projects/{project}/conversation-attachments/{id}`.

| Operation | JSON body |
| --- | --- |
| `/attach` | `{"id":"new-report","artifact":"0123456789abcdef0123456789abcdef"}` |
| `/list` | `{}` |
| `/detach` | `{"id":"new-report"}` |

The optional `attachments` array shares up to 16 existing references from
the same project. List returns the recipient's attachments and the shared
references that remain readable. Attach and detach require current project
write access. Each delegation can create up to 16 attachment records over its
lifetime, including detached records and abandoned preparations. Delegated
records can occupy up to 384 of a conversation’s 512 historical slots,
leaving at least 128 slots available for attachments made directly by its
owner. The conversation still allows at most 64 live attachments.
A delegation can detach only attachments it created. A
recipient uses the ordinary project catalog API to inspect or download
returned artifact IDs.

Delegated attachments accept inert HTTPS references and inspected,
nonsensitive PNG, JPEG, WAV, or MP4 files. This API exposes attachment
references and metadata. It does not grant model access, conversation
message access, or worker credentials.

Run the signed delegation fixture against native SQLite and local workerd
from the repository root.

```sh
for host in sqlite workerd; do
  TIX_CONVERSATIONS=1 TIX_CONVERSATION_ATTACHMENTS=1 TIX_ATTACHMENT_DELEGATIONS=1 \
    PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 \
    python -B qa/iam_agent_sessions.py --host "$host" --profile
done
```

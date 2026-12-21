# Gate a shared task on an isolated human decision

A destination operator can configure a task to wait for a positive receipt
from a trusted human-condition issuer. Configure the gate before queuing the
task. The source and destination can operate independently. Neither needs
access to the other project's graph. Transfer only the opaque condition
receipt over an approved channel.

Use a signed `POST /projects/{project}/tasks/{task}/human-condition/policy`
with the exact authority fields from the human-condition contract.
The condition, audience and challenge are independent opaque values. Pin the
issuer's public key and set a validity interval. Use a distinct audience
and challenge for each independently authorized destination effect. A higher
revision replaces the current policy and puts the task back into waiting.
An unknown gate returns 404 on the read route.

A destination relay with task read and write access submits the signed DSSE envelope as the string `proof`
in a signed `POST .../human-condition/receipts` with a stable `operation`
ID. The destination verifies the proof against its own current policy.
Malformed, expired, out-of-scope and already spent evidence cannot release
a task. A successful delivery atomically stores the permanent replay key
and releases the waiting prerequisite. Other task, phase, claim and
workflow requirements still apply. The replay key remains spent across
issuer rotation and policy revisions, including after proof expiry.

Read the current state at `GET .../human-condition`. If a delivery times out,
retry the same operation and exact proof once with the same relay identity.
The historical receipt is idempotent even after withdrawal. Check the current
state separately before acting on a recovered receipt. If there is still no
answer, stop and reconcile through the destination operator. The service
performs no network polling and will not fetch a proof or another graph.

An operator can post a higher `revision` to
`.../human-condition/withdrawal` to block new claims and guarded workflow
steps. Withdrawal can arrive before an older policy and keeps it from
reopening the gate. A currently held lease remains recorded so its holder can
surrender it. Withdrawal freezes renewal and completion until fresh approval
and does not extend the lease. Withdrawal does not undo work completed
under a previously released gate. Fresh approval requires a new challenge.
The destination operator can inspect the bounded recent event history at
`GET .../human-condition/audit`; the history contains no source graph
metadata or proof bodies.

The conformance harness starts two independent SQLite hosts and two local
workerd hosts, then restarts each destination to check receipt recovery.
It requires the repository's local Worker build tools and Wrangler.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 qa/human_gates.py
```

## Older writers

Before enabling gates, drain all old service processes. Never lower the
schema version. A cold pre-migration native service at 3d7de687 refused
the upgraded database as an unsupported schema. The harness replays old
ordinary claim, renewal, ownership replacement and completion SQL against
the migrated SQLite files from both hosts. Triggers reject those writes
while a gate is closed. Shortening and surrender remain possible. The
triggers do not cover arbitrary workflow role effects from a stale process.
Keep the [rollback checks](acceptance.md) in force.

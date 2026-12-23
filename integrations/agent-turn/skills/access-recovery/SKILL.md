---
name: access-recovery
description: Recover Tix deployment access when a worker must enroll or lacks a specific project permission. Use for private access requests and verification before retrying blocked work.
---

# Recover Tix access

## Prompt for macOS Keychain access

When a local signer reports a locked login Keychain, use the interactive
unlock in the operator's logged-in GUI session before asking them to act.
Check the selected Keychain with `security default-keychain`. For the login
Keychain run `security unlock-keychain -u "$HOME/Library/Keychains/login.keychain-db"`.
Tell the operator to enter their password only in the macOS dialog. Never
request a password in chat or pass it on the command line. Success can be
silent. Retry the signed read. Unlocking does not grant item access.

For retired workers check `tix credentials gc --help` first. If either
flag below is missing, use a verified build with both flags before retrying.
Inspect `tix credentials cleanup-status` and
`tix credentials gc --dry-run`. Check `tix credentials gc --help` for
`--interactive`. Run `tix credentials gc --interactive` in a foreground
operator terminal outside a signing session to request access to audited
pending items. Explain the pending count before starting. Each worker can
trigger a separate dialog. Start with one worker and check that the installed
help documents the one-worker default before running. Only use `--limit N`
for a requested batch. Stop if the operator reports repeated prompts. Verify the requesting binary and item before approving.
A one-time approval can still leave the second check denied. Preserve
denied records, check cleanup status again and verify live signing. Never
broaden Keychain permissions or delete unknown items to clear a warning.

## Identify the missing access

Use the assignment, target origin, project, and original worker identity.
Identify the failed command, the smallest branch scope, the missing
permissions, and the necessary duration. Check that the operation is part
of the assignment. A 403 can indicate a policy limit or the wrong role.
A 404 can indicate a missing target or a target hidden by policy. Verify
the assigned role and target before treating either as missing access.
A disconnect, 429, or transient server error is an interruption. Reconcile
a write with an unknown outcome before you act again. Stop this procedure
if the cause is unclear. Continue independent work
that the assignment and current grants permit.

Keep the original worker signer for the request, verification, and retry.
Keep administrator actions with the authorized administrator. As a worker,
submit, track, and verify only your own request. Never use
an administrator profile, transmit secret keys, or create a new identity
to bypass a refusal. A project signing session cannot sign deployment
calls. Use the same worker's existing local Nostr profile outside the
project signing session. If that profile is unavailable, report the
blocker to the assignment owner.

## Send one request

Look for a pending request for the same signer, origin, project, scope,
permissions, duration, and assignment. Reuse its private state file.
For a known worker identity that needs enrollment, use `tix access request`
without `--elevation`. Use `tix join` only for an approved first-time
enrollment of a new worker profile.

For additional rights, use this form with the exact missing permissions.
Set `STATE` to the private request state path and `HANDOFF` to a new private
path in a directory that only the worker can read. Use an explicit target
and profile.

```sh
tix --origin "$ORIGIN" --project "$PROJECT" --profile "$PROFILE" \
  access request --elevation --state "$STATE" --handoff-file "$HANDOFF" \
  --scope "$SCOPE" --permission "$PERMISSION" --duration-seconds "$SECONDS_NEEDED" \
  --reason "$REASON" --ticket "$TICKET" --agent-identity "$AGENT"
```

Repeat `--permission` for each necessary permission. Leave out delegation
unless the assignment explicitly requires it. Give the reason and
assignment identifiers to the reviewer. Send one link or code only to
the intended reviewer through an authorized private channel. Keep the
link, code, QR, and handoff file out of tix comments, commits, chat logs,
and command arguments. Record only the request ID and non-secret context
in the tix.

If the submission response is missing, rerun the original command with
the same state file and unchanged request inputs. Use a fresh
`--handoff-file` path. This preserves the original operation ID.
If the request is pending, use `tix access status --state "$STATE"` or a
bounded `tix access wait --state "$STATE" --timeout-seconds 60`.
Continue work that does not need the requested access.
Stop the blocked work if the decision is denied, expired, cancelled,
ambiguous, or if the target or signer no longer agrees with the request.
Report the result to the assignment owner.

## Verify access and resume

Require `access_verified: true` from the original worker's status or wait
command. Treat `approved_unverified` as blocked. The status `expires_at`
is the request deadline. To check the live grant, use the same worker
profile outside the project signing session:

```sh
tix --origin "$ORIGIN" --project "$PROJECT" --profile "$PROFILE" access list
```

Find the grant whose `id` is `iam-REQUEST_ID`. Use `--after` with each
`next_after` cursor until you find the grant or reach the end. Compare its
`scope`, `permissions`, `expires_at`, `delegable`, `recipient`, and
`project` with the blocked operation. Stop if the grant is missing,
expired, insufficient, or belongs to a different signer or project.

Before retrying a write with an unknown outcome, look up its original
operation ID or receipt on the same target. If the write succeeded,
continue from its result. If the outcome remains ambiguous, stop and
report it. When the action is known to have failed and its preconditions
still hold, retry it once with the original worker signer and any original
operation ID. Stop if that retry fails.

Use [record-findings](../record-findings/SKILL.md) to record a durable
finding without including private handoff values.

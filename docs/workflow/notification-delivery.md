# Agent notification delivery

The agent-turn delivery ledger serves commit and memory notification
adapters. It has no listener and does not initiate a Git or Tix request.
The feed adapter authenticates source records, checks destination access
and renders the accepted notification.

## Session attribution

An adapter builds the audience from the canonical deployment and project
and the destination's verified session public handle. Keep that handle
for turns, claim changes, reconnects and resume of the same logical
session. A new session uses a new handle, even with the same signer.
The adapter obtains current possession proof through the session identity
mechanism. The ledger accepts the adapter's verified result. It does not
authenticate an environment value or a public key supplied by a caller.

A commit candidate needs an origin bound by the authenticated commit
producer to its exact object ID. Commit author, Git email, ref position
and signing principal alone cannot establish session origin. Relays carry
the original attribution with the original event identity. They must
reverify that immutable binding independently of any previously cached
ledger evidence when translating or replaying the record. A memory
candidate uses the authorized record's `origin_session`,
`meaningful_revision` and `revision_session`. Metadata-only changes must retain
the meaningful revision and its editor for notification purposes.

Call `screen` before ranking or rendering. It rejects a commit from the
destination session, and a memory whose creator or current meaningful
editor is the destination session. These rules cover every priority and
freshness class. Missing attribution suppresses the candidate. Distinct
verified attributions for the same change poison that identity in the
local state, including while an access check is in progress. The source
adapter must establish attribution before scheduling a candidate.

## Access, retries and receipts

Use one project namespace across feeds, hooks and reconnects. The commit
object ID or memory ID and meaningful revision identify the change.
Session-scoped deduplication applies across feeds and claims.

Call `offer` with an access check for the exact change and destination.
Use current signed access and the current authorized projection within
the supplied absolute deadline. The check returns true only when it can
verify both. Render that authorized projection only after receiving an
offer receipt. A check has a five-second reservation. A failed check can
retry after five seconds, with at most three attempts per session and
change. Concurrent checks and expired reservations cannot override the
winning offer. Read `retry_at` to retain a candidate with a pending access
retry instead of advancing irreversibly past it.

An offer is durably recorded before the adapter receives its receipt.
After the adapter accepts delivery, call `confirm`. The same receipt can
be confirmed again safely. If the adapter dies or loses its acknowledgement
after receiving an offer, the ledger treats that handoff as uncertain and
suppresses a repeat. This prioritizes avoiding duplicate notices over
retrying an unconfirmed handoff. Do not enqueue the same offer for delivery
through an independent ledger.

Each feed tracks a bounded unsigned cursor and advances it using
compare-and-set after handling the source page. The ledger does not move
a cursor when it screens or offers a candidate. If relevance depends on
the active files, advancing a cursor past a currently disjoint change
requires a separate way to rediscover that change when the files become
relevant. Access denial and temporary file irrelevance are different
decisions.

## Local state

Use `DeliveryLedger.for_workspace` so all worktrees and local relay
consumers use the same private state under
`$XDG_STATE_HOME/tixology/notification-delivery` or the default local state
directory. Keep the ledger and session identity together across restarts.
If the state is lost, use a new session identity before enabling notices.
State contains hashed identity keys, bounded cursors, retry timestamps and
opaque receipts. It contains no prompts, transcripts, file names, memory
payloads or session secrets.

SQLite limits the ledger to 16 MiB and reserves four pages for retirement
transactions. Active audiences keep their receipts without a time limit,
so reconnects cannot make old changes eligible. Capacity exhaustion raises
`LedgerCapacityError`. Surface that state in the adapter and pause delivery.

Call `retire(audience)` only when that verified destination has permanently
ended. Retirement is scoped to its project and session, releases its
receipts and cursors, and leaves an exact fence against reopening the same
audience. It also releases unconflicted attribution that no active audience
references. All recorded conflicts remain fenced. An active audience's
unconfirmed offers and duplicate protection survive retirement of other
audiences. Reused pages make room for delivery without resetting the
ledger. When the retained fences alone reach capacity, keep the ledger and
surface the paused state. Never clear the database while using its old
session identities.

The default state directory also works for non-Git workspaces and inside a
home directory that happens to have a dotfiles repository. Keep state
outside Git metadata and ordinary worktrees. When using the home directory
itself as the worktree, choose an external `XDG_STATE_HOME`.

After refreshing and byte-checking an isolated plugin installation with
the repository's plugin test instructions, run the synthetic suite.

```sh
TIX_NOTIFICATION_TEST_PLUGIN="$installed" python3 -B qa/test_notification_delivery.py --profile
```

## Local Git commit notices

An assigned Codex or Claude Code session can receive commit notices from
another assigned session in a linked worktree. Enable signed path policy on the destination assignment. Use a CLI that
supports `tix learn commit-origin`.
Set up the [logical session key](memory-criticality.md#logical-session-setup)
before launch. Keep the same key on resume. Give each new session a
separate key, including sessions that use the same account signer. The
launch binds the capability by its hash. The private feed binds the
verified public key to the native session ID across launches.

The agent-turn Git shim records object IDs from successful `git commit`,
`git merge` and `git rebase` commands. It writes a unique action marker
to the local Git reflog for each observed command. A fast-forward merge
does not generate a record. A rebase that repeats an equivalent patch with
the same Git author and subject does not generate a second record. The
comparison includes whitespace and patch context. For a branch rebase,
the adapter uses the marked update in that branch's reflog to find its
original tip. A rebase command that stops at a conflict supplies no
notice. A successful `git rebase --continue` can supply notices for the
commits it creates when the original tip and base are available in Git's
rebase state. Earlier commands in the same rebase do not supply notices
on continuation.
The producer signs the full commit ID and the repository scope with its
logical session key. The repository scope includes the canonical Tix
origin, project and local Git common directory identity. The receiving
hook verifies the proof again. Git author metadata is shown for attribution.
The verified session proof sets the notification origin.

The hook checks for notices after a tool call and when the user submits a
prompt. The session footprint includes known edit paths and recent explicit
file accesses. A recent commit can become eligible after the session first
accesses a matching file. The hook checks current signed read permissions
for the paths it will show. Each notice contains the full commit ID,
subject, author, applicable paths and a path-limited Git diff command.
The command is an argument list. Quote each argument as a separate shell
word if you run the command in a shell.

A rename can match the old path, the new path, or both. A deletion can match
a path still in the session footprint. Paths come from the commit tree
difference against its first parent. Working-tree changes do not supply
commit paths. A command outside the assigned Git shim, a Git command with
an existing reflog action, or an unavailable local commit object gives no
notice. The hook does not contact other machines for commits.

The private local feed retains up to 1,024 records for 24 hours and has an
8 MiB SQLite limit. Each Git operation can supply up to 64 commit IDs.
A rebase can compare up to 128 original commits. Each commit can supply up
to 256 changed paths. A hook gives up to four
notices with up to 12 paths each. The tool keeps its original exit status
when the feed cannot record a notice. The producer reports the failure.
Keep the delivery ledger and the feed together across session resumes.

After you refresh the isolated plugin installation, run the fixture suite.

```sh
TIX_NOTIFICATION_TEST_PLUGIN="$installed" python3 -B qa/test_commit_notifications.py --profile
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tix proof_binds_exact_commit_and_scope
```

The fixture drives the installed hooks and Git shim. It checks delivery to
different logical sessions with the same signer and with different signers.
It uses a test Tix process and synthetic session proof. The Rust test
verifies the native proof against the exact scope and object ID.

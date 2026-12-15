# Resolve a ticket

Use `tix resolve` to record the outcome of a ticket. Provide the current
ticket version, a reason, and at least one evidence reference.

```sh
tix resolve original duplicate --target canonical --expected-version 4 \
  --reason "Both tickets describe the same failure" --evidence urn:tests:failure
tix resolution original
```

Use one of these outcomes.

| Outcome | Effect |
| --- | --- |
| `fixed` | Records successful completion. The ticket must already have completion evidence or the caller must use the current ordinary lease and exact work revision. |
| `duplicate` | Records the preferred ticket and closes the duplicate to new claims. |
| `superseded` | Records the replacement ticket and closes the superseded ticket to new claims. |
| `obsolete` | Closes work that no longer applies. |
| `rejected` | Closes work that did not pass review or was declined. |
| `reopened` | Restores the original ticket after an unsuccessful resolution. |

The write requires read and write access to the original ticket. Duplicate
and superseded outcomes also require read access to the replacement. The
replacement chain cannot include the original ticket. The service checks up
to 128 links. A ticket with an active ordinary lease can be resolved by its
holder with `--revision` and the bound lease. Use `--token-file` when a
manual command needs to supply the lease. Pending revisions and held
detached reviews still need their existing decisions. A pinned workflow
keeps its own completion rules.

## Recover required work

An unsuccessful resolution does not generate completion evidence. Existing
dependencies on the original ticket remain blocked, even after the
replacement completes. An accepted phase member with an unsuccessful
resolution also blocks verified phase integration.

Use the most recent event ID from `tix resolution ORIGINAL` when reopening.
The service requires that same event ID for any later outcome. Reopening a
duplicate or superseded ticket also requires current read access to the
recorded replacement. This authorizes the caller to supersede the recorded
two-ticket decision and keeps the replacement private if access has changed.
An operator with access to both tickets can reopen the original.

```sh
tix resolve original reopened --expected-version 4 \
  --expected-resolution RESOLUTION_EVENT_ID \
  --reason "The consumer still needs this work" --evidence urn:review:requirements
```

The original ticket becomes eligible for normal claim and review again.
The dependency waits for its verified completion. Reopen keeps the
previous resolution in history. A successful completion cannot be reopened
with this operation. Legacy document fields remain descriptive. Use the
resolution ledger to read the operational outcome.

## Read the result

`tix resolution` returns version 1 JSON with the current record, reverse
links, and up to 32 visible history entries. The canonical field identifies
the last replacement on the visible forward path. It returns the original
ticket ID if the caller can read no forward link. A record linked to an
unreadable ticket does not appear in either direction or in visible history.
The command reports the outcome, reason, evidence, actor, and recorded
event ID for each visible record.

Unsuccessful terminal tickets have status `resolved`. They are excluded
from the default unfinished list, ready queue, and queue summary. Use
`tix list --status resolved` to read the closed tickets you can see.
Completed tickets retain status `completed`. Unified search excludes both
terminal statuses from its default unfinished filter. Its completed filter
requires successful completion evidence. The all filter and previous-work
discovery report unsuccessful terminal tickets as `resolved`.

## Storage and verification

Project migration 116 adds the append-only resolution ledger, completion
and phase gate guards, and resolved watch status. The schema 25 rewind
fixture removes the ledger and restores the earlier watch view before
replaying the migrations.

Run the API suite with `TIXOLOGY_TEST_URL` set to a disposable native SQLite
or local workerd origin.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test task_resolution -- --test-threads=1
cargo test --locked --manifest-path crates/cli/Cargo.toml --test task_resolution
cargo test --locked --manifest-path crates/cli/Cargo.toml --test http task_resolution
python3 -B qa/test_workflow_working_role_schema.py
```

Profile the configured chain bound with the same disposable host origin.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test task_resolution resolution_chain_bound_profile -- --ignored --nocapture
```

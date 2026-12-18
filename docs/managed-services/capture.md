# Model events and interactive screens

Use the capture journal to answer which events a host observed and in what
order. It stores the event kind, a monotonic sequence and a host timestamp.
User and assistant message bodies, tools' arguments and results, and raw
terminal bytes stay out of the journal. Capture cannot reconstruct a
conversation or prove that an action succeeded.

## Read a page

The trusted supervisor supplies the current authority policy, revocations
and clock on every read. Bind the signed command to the exact assignment
and stream generation. Use `AccessQuery::payload(&pin)` and the next
journal access sequence. A new admission uses envelope sequence 1. The
journal independently serializes all reads by `access_sequence`.

For a transcript grant, start with `after = 0` and a limit from 1 through
128. Pass the returned `next` as the next page's `after` while `more` is
true. Sign each page separately. The journal retains at most 4,096 events
and prunes events older than its configured age on activity. The maximum
age is seven days. A stale cursor reports the missing range. Restart and
overflow markers identify gaps. A silent host provides no evidence that
the worker was idle. Unknown event kinds do not imply successful delivery.

Schedule `sweep_retention` for idle journals, including closed sessions.
Age limits apply on access, recording and sweep. They require an active
supervisor to expire data during idle periods. Accepted reads are audited.
Denied requests cannot write journal entries or advance the sequence.

The supervisor must preserve the journal and access sequence across
restarts. A restored stale database cannot independently detect rollback.
Use a new assignment and stream when reusing a worker. Keep the journal
private and outside the worktree and engine home.

## Read a screen

A transcript grant cannot read the screen. Screen requests need a separate
screen grant, `after = 0` and a signed line count from 1 through 128.
The supervisor commits the authorization audit before invoking the terminal
reader. A failed capture still consumes the access sequence. The journal
retains up to 4,096 recent audits.

Only exact complete lines approved in the host's `ScreenPolicy` can leave
the host. An empty policy hides every line. Approve fixed, non-sensitive
status lines only. Each approved value is at most 512 bytes. Other lines
contribute to the hidden count. A frame over 16 KiB fails. Native model
protocols use pipes and have no interactive screen.

## Enable capture and verify it

Call `ManagedSession::enable_capture` before launch and keep the returned
monitor. Save the exact
`monitor.pin()` before preparing signed reads. The numeric assignment label
alone is insufficient. Each journal has a fresh stream identity. Retry
`Busy` during a write. On `Closed`, use `CaptureJournal::open_for_read`
with the saved pin to read and audit without appending a restart event. Check monitor health
for failed writes and dropped observations. A bounded channel keeps storage
off the turn delivery path. Coverage is limited to frames the adapter reads.
A successful turn does not prove every event reached the journal.

For an interactive worker use the
[screen client and supervisor setup](../../crates/agent-screen-cli/README.md).
The terminal adapter bounds snapshots to 64 KiB. The host further limits
the input to the journal and reports truncation.

```sh
tix-agent-screen --policy /private/screen/client.json screen --lines 20 < screen-proof.json
```

To run the local tests, install tmux and Python 3, then run from the checkout.

```sh
set -e
umask 0002
for component in agent-capture agent-transport agent-session agent-terminal agent-screen-cli
do
  manifest="crates/$component/Cargo.toml"
  cargo test --locked --manifest-path "$manifest"
  cargo fmt --manifest-path "$manifest" -- --check
  cargo clippy --locked --manifest-path "$manifest" --all-targets -- -D warnings
done
```

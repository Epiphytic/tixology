# Route task references to a local inbox

Build the subscriber separately from the regular Tix CLI.

```sh
cargo build --locked --release --manifest-path crates/agent-router-cli/Cargo.toml
router="$PWD/crates/agent-router-cli/target/release/tix-agent-router"
```

Use a private directory on local storage supporting atomic rename without
replacement, such as APFS or ext4. After interrupted initialization a
private `.router-init-*` file may remain. Retry init if no inbox was
published. Supply absolute paths and mode
0600 for the two input files. In the policy, select a trusted Tix executable,
the service origin, the reader profile and public key, and exactly one
[publisher stream](events.md#deliver-signed-task-references). Replace the
example keys with the 64-character lowercase public keys for the account.

```json
{
  "origin": "https://tix.example.org",
  "profile": "reader",
  "tix": "/home/worker/.local/bin/tix",
  "pin": {
    "project": "demo",
    "task": "work",
    "publisher": "PUBLISHER_KEY",
    "reader": "READER_KEY",
    "generation": 1,
    "selector": {
      "role": "worker",
      "project": "demo",
      "workflow": "build",
      "task": "work",
      "supervisor": "local",
      "lifecycle": "running"
    }
  }
}
```

The supervisor supplies the second file with its current routing context
in the same shape as the selector. These are trusted local values.
Version 1 events carry project, task and publisher. The host supplies
role, workflow, supervisor and lifecycle. A context change holds the
route. The reader also needs live access to the publisher's task.

```sh
state="$HOME/.local/state/tix-inboxes/work"
"$router" --state "$state" init --policy "$policy"
"$router" --state "$state" poll --context "$context"
"$router" --state "$state" run --context "$context" --period-ms 5000 --cycles 12
"$router" --state "$state" status
"$router" --state "$state" pending
```

Poll and run use the selected CLI and its signing session. Keep signing
credentials out of both files. Run emits a report each round. It stops
on hold, at the cycle limit or before another round would exceed its
one-hour budget. Overlapping pollers cannot acquire the same lock.
The default batch reads at most four pages of 64 references each.
A rate limit delays later polls. A missing grant, invalid page or gap
holds the cursor. Check authority and reconcile the stream before
running `resume --context "$context"`.

## Consume one wake

Read `wake` to recover the current intent after a lost reply. A burst shares
one wake. The subscriber never starts a model or executes a command.
For each item, read the authoritative record and handle it under current
authority. Acknowledge with `ack ID` using the inbox item's numeric ID.
Read the next pending page until empty. Then use `ack-wake ID` with the
wake ID. The subscriber refuses to clear a wake while items remain.

Repeated eligibility, edit and workflow updates coalesce by reference.
Distinct comments, suggestions, reviews, commands and errors remain in
the inbox. A response advances the cursor without creating a wake.
Expired events are recorded without waking. A signed checkpoint can add
references but cannot remove unacknowledged attention. The publisher is
responsible for the completeness of a replacement snapshot.

## Handle capacity and generation changes

At 1,024 pending references, process and acknowledge existing items before
resuming. Each generation allows 4,096 events. Publishers must also stay
within 4,096 distinct references per generation, including additions in
replacement checkpoints. The subscriber preserves its replay history and
refuses `resume` on a `generation_exhausted` hold. Keep the previous inbox
and its acknowledgments intact when a generation ends. Verify the signed
checkpoint, account for outstanding references and check the authorized
head. Initialize a separate state directory with a new pin for the next
generation. Never reset an existing inbox to bypass a hold. If more than
one generation was missed, reconcile with authoritative task state first.

## Reproduce the offline burst

Use a disposable signing session from the CLI test harness. Run from
the checkout root with the Worker build prerequisites installed.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tixology
cargo build --locked --manifest-path crates/agent-router-cli/Cargo.toml
harness=$(cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology --no-run --message-format=json | jq -r 'select(.executable != null)|.executable')
for engine in sqlite workerd
do
  PYTHONPATH=crates/native/scripts PYTHONDONTWRITEBYTECODE=1 WRANGLER_SEND_METRICS=false uv run --with rdflib==7.4.0 --with cryptography python -B qa/managed_routing.py "$engine" crates/cli/target/debug/tixology crates/agent-router-cli/target/debug/tix-agent-router "$harness"
done
```

On macOS arm64, processing 50 offline references took 0.572 s on
SQLite and 0.519 s on local workerd. Both produced one wake with three
pending items. Two idle rounds produced no further wake and revocation
held the route. These single runs measure the fixture, not a latency bound.

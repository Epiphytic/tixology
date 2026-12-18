# Managed workflow evaluation

Enable `managed-workflows` in the workflow crate. Use this library to
evaluate a transition for a managed resource. The evaluator takes data
from the caller. It does not read the clock, write a database or run
commands. Existing ticket packages keep their own states and guards.

## Register definitions

Group the definitions for a workflow and its children in a bundle.
Give each definition a unique name and an object kind. For each state,
select a trigger, a guard, the required evidence, the next state and
an effect. Register the bundle with `Catalog::register` and keep the
returned SHA-256 pin. The pin covers the complete bundle, including
the children. Preserve array order when you store the definition.

Use a new pin for a changed definition. Retain the prior bundle until
all instances that use it have finished. Before recovery, load the
original bundle and compare the pin. If it is missing, stop recovery.

## Evaluate a transition

1. Use `Instance::start` with the registered pin, definition name,
   initiator and time in Unix milliseconds.
2. Verify the input against [local authority](authority.md). Supply
   authenticated actor and role information. Check evidence before
   supplying its digest. A digest cannot establish who issued the evidence.
3. Deliver a signal for a subscribed topic, an approval decision or
   a timer. Use a clock that does not move backwards for the instance.
   Keep reviewers separate from participants. The initiator counts
   as a participant.
4. Commit the input, snapshot and action intents together. Apply the
   [delivery and recovery rules](events.md#delivery-and-recovery) before
   sending an action to an external service. Record the actual outcome.
5. On restart, use `Instance::restore` with the trusted snapshot. Keep
   the role history, timer deadlines, retry counts and child frames.
   Registering a replacement bundle cannot change the pin in this snapshot.

A timer specifies when an input becomes eligible. The caller must deliver
that input. Every entry to a state with a timer must set a deadline.
A retry has a bounded attempt count and a state for exhaustion.
Escalation calls for a decision. Compensation requests a separate action.
It does not undo an external effect by itself.

A child starts under the same bundle pin. Its parent waits for the child
to finish. The evaluator supplies the child outcome to the parent.
Reject cyclic child references before starting any instance.

## Limits and examples

A catalog holds up to 16 bundles. Each bundle can contain 24 definitions.
Each definition can have 48 transitions. Limit the stack to eight frames
and the instance to 32 participants and reviewers in total. A delay must
be between one millisecond and one day. A retry permits at most eight attempts.

The [examples](../../crates/workflow/src/managed_workflows/vectors/examples.rs)
cover the following decisions.

| Object | Behavior to check |
| --- | --- |
| Host | Reject a signal without the required health evidence. |
| Service | Reject an early timer. Retry twice, escalate and request compensation. |
| Session | Process the session signals and retain the final outcome. |
| Deployment | Start a child and return its outcome to the parent. |
| Release | Reject a participant's attempt to approve the work. |
| Infrastructure | Request compensation after failure. |
| Upgrade | Resume the host workflow with its original evidence rules. |

## Verify host behavior

From the repository root, run the engine tests and the local replay fixture.

```sh
cargo test --locked --release --manifest-path crates/workflow/Cargo.toml --features managed-workflows --test managed_workflows -- --include-ignored --nocapture
python3 -B qa/managed-workflows/replay.py
```

The fixture uses a local SQLite database and a local workerd instance
with D1 storage. It compares the saved checkpoints and the results
after restart. The upgrade case loads a new definition and resumes an
older instance. These test adapters do not install production routes.

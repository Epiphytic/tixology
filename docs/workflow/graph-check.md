# Check a task graph

Run `tix graph check --brief` to check the current project.
Use `--json` for the versioned report. The CLI sends one signed
request to the project's `POST /graph/check` route. The service
evaluates a consistent snapshot.

To check a proposed change, supply a JSON file to `--proposed`.
Use `--proposed -` to read the request from standard input.

```json
{
  "changes": [
    {"op":"remove","kind":"depends_on","from":"task-a","to":"task-b"},
    {"op":"add","kind":"phase_prerequisite","from":"delivery","to":"build"}
  ]
}
```

`from` is the consumer and `to` is the producer. Apply the hypothetical
changes in the supplied order. An add of an existing relationship or a
remove of an absent relationship has no effect. The proposal can contain
up to 100 changes. The report evaluates the current and proposed graphs
from the same snapshot. A graph check never creates or removes an edge.
Use the normal review and mutation operations for any eventual repair.

## Results

The JSON report contains `version` (`1`), `current`, and `proposed`.
`proposed` is null when the request has no hypothetical changes.
An assessment contains `outcome`, `visibility`, and `findings`.
Its outcome reflects the most severe finding in this order.
Infeasible has precedence over unknown, then conditional, then feasible.

| Outcome | Meaning | Exit |
| --- | --- | --- |
| `feasible` | Every milestone has a known completion route. | 0 |
| `conditional` | At least one known route depends on an outstanding event, such as review or an integration receipt. | 0 |
| `unknown` | An outcome depends on unavailable evidence or the graph is incomplete. | 4 |
| `infeasible` | At least one milestone has no completion route under the modeled conditions. | 5 |

Use the proposed outcome for the exit status when the request supplies a
proposed graph. The CLI prints the report on standard output and diagnostic
errors on standard error. Exit 1 means a command failure. Exit 2 means
invalid CLI input. The [CLI contract](agent-cli-contract.md#output-pages-and-errors)
reserves exit 3 for an uncertain write outcome.

A finding identifies an unfinished milestone, for example `task/task-a/completed`
or `phase/delivery/verified`. It shows its outcome and a witness.
A cycle lists a path back to the first milestone.
`unreachable` lists required milestones with no known producer.
`assumptions` lists possible outstanding events and evidence for the
modeled routes. A valid future `defer_until` date is a conditional wait.
Calendar dates start at midnight UTC. An invalid value is unknown.
Unmodeled managed workflow, budget, and coverage routes are also unknown.
`repair_options` lists review actions only.

Findings are sorted by severity and then by milestone name. The service
returns up to 64 findings and up to 16 values in each witness list.
The report supplies `findings_truncated` and the witness supplies
`truncated` when values are omitted. The overall assessment includes
all modeled milestones within the snapshot limit.

## Scope and limits

Project-wide task read authority is necessary for a full assessment.
A caller with narrower task read authority gets a fixed
`visibility: incomplete` assessment with reason `root_task_read_required`.
It contains no milestone identifiers or counts. The service returns
this result before reading any relationship or checking any named
endpoint. Callers without task read authority receive 403.

The graph can contain up to 500 unfinished tasks and 100 phases.
Completed tasks satisfy their prerequisites. They do not count toward
the task limit. The service
bounds each relationship list and the expanded inherited prerequisite
list at 4,000 entries. If a bound is exceeded, the assessment is
unknown with reason `snapshot_limit`.

The check uses [graph solvability rules](graph-solvability.md) for task
completion and phase integration. Its proposed graph is a solvability
projection. The existing signed mutation guards also check authority,
current workflow state, and structural rules when a change is applied.

## Verification

Run the signed API fixtures against disposable native SQLite and local workerd.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test graph_check -- --test-threads=1
cargo test --locked --manifest-path crates/cli/Cargo.toml --test http graph_check
```

Set `TIXOLOGY_TEST_URL` to the disposable host origin for the API fixture.

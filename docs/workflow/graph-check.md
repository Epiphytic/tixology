# Check a task graph

Run `tix graph check --brief` to check the current project.
The default is the brief text report, including in a pipe.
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

## Propose a dependency replacement

For an eligible native task, use the same file for preview and proposal.
Use only `depends_on` changes. Supply one consumer and up to 100 distinct
targets. For example, replace one prerequisite with another.

```json
{"changes":[
  {"op":"remove","kind":"depends_on","from":"delivery","to":"old-build"},
  {"op":"add","kind":"depends_on","from":"delivery","to":"new-build"}
]}
```

```sh
tix graph check --proposed plan.json --json
tix graph suggest --proposed plan.json --expected-revision "$DEPENDENCY_REVISION"
```

Review the proposed outcome. Copy the exact `dependency_revision` from
that report. If the field is absent, do not submit the proposal.
The signer needs task root read access and permission to suggest the edit.
Use an open, unassigned native task with no lease or protected work.
The diagnostic limits are 500 tasks, 100 phases and 4,000 relationships.
A report with `snapshot_limit` has no dependency revision.
The revision covers the project topology. An unrelated graph change can
invalidate a proposal.
An independent signer with approval and write access checks the proposal
before running `tix approve ID`. Approval checks the graph and the revision
again. If the graph changed, start with a new preview.

## Read more findings

`visibility` describes the readable scope. A complete view can have
more than 64 findings. If `findings_truncated` is true, use
`next_findings_offset` from the applicable assessment.

```sh
tix graph check --json --findings-offset 64 --expected-revision "$FINDINGS_REVISION"
```

Use `.findings_revision` from the first report for `FINDINGS_REVISION`.
Use the same proposal file for each page of a proposed assessment.
The offset applies to both assessments. Each request reads a new snapshot.
If the service returns HTTP 409, start again with the first page.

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
modeled routes. An active [task deferral](../task-loop.md#defer-a-tix) is a
conditional wait. For a task with no operational deferral history, the
graph also checks its legacy `defer_until` field. Calendar dates start at
midnight UTC. An invalid legacy value is unknown.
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

## Graph changes

The service checks a graph change in the transaction that applies it.
It checks the final result of a batch after all references are available.
A change that makes a previously solvable task or phase impossible
returns HTTP 409. The service rolls back its writes and receipts.
A duplicate or superseded resolution does not complete the original
ticket. If other work requires that completion, change the requirement
before you close the original ticket.

The check permits repairs and unrelated changes when an older graph
already has impossible goals. A wait for review or uncertain workflow
evidence does not by itself make a goal impossible. The service can
still detect a mandatory prerequisite with no completion route.
A scoped client receives the conflict without identifiers for the
affected work. Use a signer with root task read access to diagnose it.

The write check covers up to 4,096 relevant tasks, 512 unfinished
phases, and 32,768 relationships in each input set or in the expanded
phase prerequisites. Successful task completion and verified phase
integration remove work from these limits. An unsuccessful resolution
of required phase work still counts because its completion is missing.

If the service cannot check the graph within these limits, it rejects
graph edits and rolls them back. Successful task completion and
verified phase integration can continue after the usual checks for
authority, revision, and evidence. This lets an older project return
under the limits in more than one step. The diagnostic command has
separate, smaller limits.

The check runs after task creation, graph edits, and phase and workflow
changes. It also checks revision application and withdrawal, proposal
approvals, handoffs, Beads imports, and ticket resolutions. Read operations and operations that
do not change the graph can continue without the write check.

## Inspect dependencies

Use `tix graph dependencies` to inspect a tix or phase. The CLI sends one
signed read to `POST /graph/dependencies` and prints versioned JSON.

```sh
tix graph dependencies --task task-a
tix graph dependencies --phase delivery --direction downstream --depth 3
tix graph dependencies --task task-a --direction both --include-completed
```

The default direction is upstream, the default depth is two hops, and each
page contains up to 25 rows. Select a depth from 1 to 8 and a page size
from 1 to 100. Copy `next_cursor` to `--cursor` with the same project,
signer, target, direction, depth and history filter. The cursor is null at
the end of the view. The service orders rows by shortest hop, relationship
kind and endpoint IDs. If evidence changes between pages, the cursor stops
the read with a conflict. Start again at the first page. A view is limited
to 512 relationships. The `truncated` field marks an incomplete result at
this limit.

Each row identifies the consumer and producer. A `depends_on` row is
blocking while the producer tix is unfinished. A phase prerequisite or
inherited phase gate reports the required integration milestone and its
recorded review or merge evidence when available. A valid revision-specific
review override can satisfy that gate. Traversal stops beyond satisfied
phase gates by default. A `phase_member` row describes phase structure.
A `shared_prerequisite` row identifies two tix with the same unfinished
prerequisite. It is an advisory shared-work risk and traversal does not
follow it.

The operational view omits completed tix. The server resolves their
prerequisites from completion state. Verified assignment briefs also omit
satisfied dependency rows and their links, without reading the completed
tix body. Use `--include-completed` to inspect historical links, including
satisfied phase gates. History contains graph metadata only. Use a
separate authorized tix read for the document.

A scoped reader gets only visible endpoints and visible sources of
inherited or shared relationships. An empty or truncated dependency
view cannot establish readiness. Use the ready queue to select work.
Use `tix graph check` for a project-wide solvability assessment.

## Verification

Run the signed API fixtures against disposable native SQLite and local workerd.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test graph_check --test graph_dependencies -- --test-threads=1
cargo test --locked --manifest-path crates/cli/Cargo.toml --test http graph_
```

Set `TIXOLOGY_TEST_URL` to the disposable host origin for the API fixture.

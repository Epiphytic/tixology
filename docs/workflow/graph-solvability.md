# Graph solvability

Use one consistent snapshot of the project and the proposed change. Include
all applicable tix, gates, and workflow revisions. A goal is an exact fact
that the work must produce, for example successful closeout of a tix.
Check each required goal. A runnable tix can exist in the same graph as
another tix that can never complete.

## Completion model

Represent the snapshot as a finite set of facts and possible actions.
Each action adds one fact after all its prerequisites are true. More than
one action can produce the same fact. Each such action is a separate
alternative. An empty set of prerequisites allows the action immediately.
An empty set of alternatives gives no route to the fact.

Facts refer to the applicable revision, attempt, or target when the gate
requires that identity. The initial facts have evidence in the snapshot.
A permitted future local action can add a fact. Use a named external fact
when the gate depends on a known independent event with a possible source.
Use an unknown fact when the available evidence cannot establish the gate
or its producer. Examples include unreadable work, an unsupported workflow
predicate, or an incomplete snapshot. A fact that an authoritative and
complete snapshot proves impossible has no initial value and no producer.

For each goal, search from the initial facts. Apply an action only when
all its prerequisites are present. Classify the goal in this order.

1. **Feasible.** A sequence of local actions reaches the goal.
2. **Conditional.** A sequence reaches the goal if the named external facts
   occur. An open review by a known independent authority and a pending proof
   from a known provider can be external facts.
3. **Unknown.** A sequence reaches the goal only if unknown facts are
   available. An unknown workflow, hidden producer, or incomplete state can
   therefore prevent a finding of infeasibility.
4. **Infeasible.** No sequence reaches the goal even with the named external
   and unknown facts. An unknown in one route cannot conceal a proven
   impossibility that blocks every route.

Use the assumptions for each case only at the gate they can satisfy. For
example, a merge service can provide proof of a merge. Its availability
cannot satisfy a tix completion required before the integration action.
Do not add an external source solely because a goal is blocked. Treat
exclusive choices, revocations, changes of revision, and conflicting facts
as separate snapshots or state paths. If the projection cannot represent
these conditions, mark the affected route unknown. This model assumes
that facts remain true within one search and that their effects can occur
in any order allowed by their prerequisites. It does not predict time to
completion.

## Tix and workflow gates

| Input | Projection |
| --- | --- |
| Direct task dependency | The consumer action requires its target's completion fact. Native `depends_on` edges are conjunctive. Keep `references`, `records` and non-blocking Beads relationships out of the prerequisites. |
| Inherited phase gate | For each applicable transition, include the unresolved producer gates of every containing phase. Where applicable, a producer gate has two routes. The first requires verified integration. The second requires review approval and an authorized override for that same edge and revision. A stale override cannot establish this route. |
| Phase milestone | Use separate facts for review approval, verified integration, and any other evidence the applicable workflow requires. Include the accepted open member work required by the integration route. Use the exact staged coverage and integration evidence when the profile requires it. Include a nested phase milestone only where the applicable contract requires it. A structural reachability guard can traverse an empty nested phase even when a particular integration adapter checks only accepted members. |
| Workflow role | Use the pinned package and profile, current state, and the required authority, independence, and evidence for each transition. A currently enabled transition under a known authorized local role can be local. A documented future grant, independent decision or provider result can be a named external wait. An opaque predicate or unverified grant is unknown. A dependency on another tix remains a graph prerequisite. A lease, role label, or assertion of progress cannot satisfy a missing receipt. |
| Terminal state | Seed the exact terminal fact that the consumer tests. The ordinary dependency gate uses non-null `task_state.completed_at`. A verified integration gate uses its own evidence. If a cancellation or terminal failure leaves the required fact false, it gives no completion route unless the current contract supplies one. |
| Reopen, new revision, or suspension | Recompute initial facts and actions from the new snapshot if the change clears the terminal marker or makes evidence invalid. In particular, an import can clear a source completion, and phase progress can invalidate a revision-bound override. Do not assume a future reopen, override, revision change, graph edit or bypass to make the current graph feasible. Include a documented recovery transition only when it is valid for the snapshot and fits the model. |

An AND gate is one action with all its inputs. An OR gate uses one action
per supported alternative. The phase gate override above is a current
example. Approved task coverage can give a separate closeout route where
the profile permits it. Use the closeout conditions of the coverage
route, including the exact verified covering task. An approved coverage
decision can disable the ordinary builder route. Generic OR dependency
groups are not a native `depends_on` edge type.

## Existing guard coverage

| Mutation or input | Existing protection and evidence |
| --- | --- |
| Native edge create and revision application | [Edge creation](../../crates/domain/src/forest.rs) and [revision application](../../crates/domain/src/task_revisions.rs) call the [mixed reachability guard](../../crates/domain/src/phase_acceptance.rs). It follows direct dependencies, approved task coverage, phase membership, child phases, and inherited phase prerequisites. The native edge path also protects leased and completed consumers. [Phase acceptance tests](../../qa/tests/phase_acceptance.rs) cover mixed cycles in both insertion orders and empty nested phases. The mixed-cycle cases exercise direct edge creation. They do not cover acknowledgement of a pending revision. |
| Phase prerequisite create | The [phase path](../../crates/domain/src/phase_acceptance.rs) rejects a dependency in either containment direction. It also searches from the producer for the consumer, its descendants, and its members. It checks review history and leased or completed member work. [Phase acceptance tests](../../qa/tests/phase_acceptance.rs) cover ancestral, mixed, and empty nested cases. [Workflow runtime tests](../../qa/tests/workflow_runtime.rs) cover the structural lock after review and refusal to advance while a prerequisite is blocked. |
| Phase create and task insert | [Phase creation](../../crates/domain/src/phase_acceptance.rs) registers existing tasks in the new phase and guards frozen targets. The [task insert trigger](../../migrations/0014_phase_acceptance.sql) registers new tasks in all existing enclosing phases. This applies to native creation, proposal follow-up and Beads import. Registration does not run the mixed reachability query. [Staged phase coverage tests](../../qa/workflow_staged_phase_coverage.py) cover frozen ownership when a nested phase is added. |
| Beads batch | The [importer](../../crates/domain/src/imports/beads.rs) writes the proposed edge changes before checking the resulting task graph. The import checks reachability through direct dependencies and checks affected leased or completed tasks when blockers or completion change. The [import tests](../../qa/tests/imports.rs) include rejection of a direct cycle and readiness after removal. The importer's reachability query does not traverse phase gates. The coverage edge trigger still applies. |
| Coverage decision and new dependencies | The [task coverage triggers](../../migrations/0043_workflow_task_coverage.sql) check coverage and direct dependency reachability. The [staged extension](../../migrations/0090_workflow_staged_task_coverage.sql) checks eligibility and acceptance of the exact task and revision. These SQL triggers do not use the inherited phase reachability query. The [domain preview](../../crates/domain/src/task_coverage_preview.rs) calls the mixed reachability guard before it accepts coverage. [Staged coverage QA](../../qa/workflow_staged_covered_by.py) exercises exact closeout and reopen. |
| Approval override, progress, and completion | [Phase progress](../../crates/domain/src/phase_acceptance.rs) checks stage and revision. Its [release view](../../migrations/0014_phase_acceptance.sql) accepts verified integration or the matching edge override. [Phase acceptance tests](../../qa/tests/phase_acceptance.rs) cover release, wakeup and stale approval. [Task completion](../../crates/domain/src/tasks.rs) changes the ordinary dependency fact. Workflow-specific closeout and source import can also change that fact. The transactional graph guard checks the resulting projection for verified completion and other registered graph-affecting routes. |

The current reachability guard tests stored relationships. It can visit a
satisfied gate, a covered item, or a nested phase during its structural
checks. Solvability uses only the action prerequisites and alternatives
that apply in the selected snapshot. A cycle in the relationship graph
does not by itself prove that every completion route is blocked.

## Offline verification

Run from the repository root.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s qa -p test_graph_solvability_oracle.py
```

The [oracle](../../qa/graph_solvability_oracle.py) enumerates fact states by
trying all enabled actions. It uses no server code, credentials, database,
or workflow package. The [tests](../../qa/test_graph_solvability_oracle.py)
compare it with recursive proofs for all 512 directed graphs on three
labeled tasks, including self edges, with 64 assignments of assumption
types per graph. A separate comparison checks both completion orders against
all 256 sets of action alternatives over two tasks, with 16 assignments of
external and unknown facts per set. Other tests check a runnable island beside a mixed
deadlock, conjunctive prerequisites, an alternative that escapes a cycle,
a legitimate wait, an unresolved gate and exclusion of soft links.

## Graph safety qualification

Use the pinned Lean toolchain to check the supported finite-rule model.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml -- \
  verify-graph-safety --lean /absolute/path/to/bin/lean
cargo test --locked --manifest-path crates/domain/Cargo.toml --test graph_solvability
python3 -B qa/graph_solvability_oracle_digest.py --check
```

The Lean proof checks that a reported feasible or conditional fact follows
from the stated assumptions with known rules. It proves that a fixed upper
bound excludes a missing fact even if opaque routes can apply. When that
upper bound cannot be certified as fixed, the model gives an unknown result.
The verifier checks the theorem dependencies and replays the proof object
with the pinned kernel checker. Lean then replays the
[shared graph vectors](../../qa/fixtures/graph-safety.tsv). The Rust solver
and the Python oracle check the same vectors.

The Python oracle enumerates reachable states. It independently generates
the expected outcome digests for 32,768 directed graphs with assumption
assignments, 4,096 alternative-rule cases, and 512 graphs with seeded random
rules. Rust checks those digests and shuffles each random graph 100 times.
The diagnostic suite also shuffles rules and prerequisites and compares the
complete explanation. Only supported routes contribute to a feasible or
conditional witness. A witness can show waits from more than one supported
alternative.

Signed SQLite and local workerd fixtures exercise the transaction guard,
including competing graph edits, rollback, repair of over-limit legacy data,
resolution chains, and valid phase alternatives. One shared vector maps to
a two-task cycle in a phase plan. Preview and apply reject it, and the
corrected plan can use the same operation key. Another shared vector maps
to a plan with a completed input and a timed deferral. Its goal changes
from conditional to feasible at expiry. The test checks that the
relationships and stored node stay unchanged. The native plan format
provides conjunctive dependencies. The shared opaque and alternative rules
remain part of the normalized model tests. The host fixtures also check
projection, authority, and transaction isolation.

Run the ignored profile to measure projection and classification for a
4,096-task chain and a 4,096-task graph with 32,768 relationships. The fixture
reports the median and maximum of eleven runs for each shape.

```sh
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib \
  profile_graph_safety_write_limits -- --ignored --nocapture
```

## Domain solver

Use [`graph_solvability::classify`](../../crates/domain/src/graph_solvability.rs)
with a graph of normalized facts and rules. The solver returns one result per
distinct goal in goal-name order. If a consumer needs several facts at the
same time, give the solver a goal with those facts as its prerequisites.

Build the graph from the same records that the existing guards read. Use
`edges` with kind `depends_on` and `task_state.completed_at` for direct
task prerequisites and their satisfaction. Use `workflow_phase_members`
and `workflow_phase_prerequisites` for enclosing phases and producer gates.
Use the producer stage, producer revision, and edge override revision for the
release alternatives. Use the existing integration and coverage conditions
for member work and evidence. Use the effective pinned workflow and current
attempt for role actions. Keep the structural reachability checks in
[phase acceptance](../../crates/domain/src/phase_acceptance.rs) for their
existing write paths. The solver takes the normalized snapshot as input.

Use an opaque rule for a route whose exclusive choices or non-monotone
effects cannot be represented. Include only prerequisites that the route
always requires. If the known prerequisites are incomplete, use an opaque
rule with fewer prerequisites. The opaque rule supplies an upper bound.
It cannot establish a feasible or conditional result. A known alternative
can still establish either result. When the snapshot omits a possible route,
supply an unknown fact or opaque rule for that route before using the
infeasible result.

For each assumption level, the solver counts unmet prerequisites. It adds
each attainable fact to the worklist once. It visits the rules that require
that fact and adds the results of newly enabled rules. An isolated cycle
therefore cannot start itself. A valid alternative or a satisfied prerequisite
can release a cycle. The fixed-point search visits each fact and each
prerequisite occurrence at most once per level.

Regenerate the independent oracle digests and run the Rust conformance tests.

```sh
python3 -B qa/graph_solvability_oracle_digest.py
cargo test --locked --manifest-path crates/domain/Cargo.toml --test graph_solvability
```

The Rust tests compare all 32,768 direct graph cases and all 4,096 sets of
alternative rules and assumptions with the Python oracle. Each case also
runs with the input lists reversed. The committed digests let the Rust tests
run on hosts without Python.

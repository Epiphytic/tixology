---
name: phase-dependency-review
description: Review phase prerequisites and queued work before a large parallel dispatch or a phase concurrency increase.
---

Run this review when a coordinator requests high parallelism, before increasing a phase worker limit, or when a handoff changes an assumption other workers rely on.

1. Read the current phase plan, acceptance decisions, active claims and the queue in the coordinator's authorized scope. Use `tix ready` for ready candidates, `tix read ID` for context and `tix status ID` for known queued or active tickets. The ready list omits blocked and leased work. Inspect the readable graph for those dependencies. Mark incomplete visibility.
2. For each proposed pair of concurrent tasks, identify what each consumes and produces. Check shared migrations, schemas, API contracts, generated artifacts, test infrastructure, deployment order and integration ownership. Cite a ticket, file or decision for each suspected dependency. Shared paths alone do not prove an ordering requirement.
3. Distinguish hard prerequisites from coordination risks. Prefer integration of the producer as the release milestone. Use review approval only where an authorized decision explicitly permits consuming that exact reviewed revision. Invalidate that assumption if the revision changes.
4. Return the independent tickets, each proposed dependency with direction and release milestone, any unresolved question and a justified worker count. Include current claims when counting slots. A concurrency cap alone cannot express ordering.
5. Submit proposed graph or scope changes through the project's authorized workflow. Leave scoped work awaiting acceptance. Re-read state before dispatch. If a proposed hard edge would form a cycle, surface the conflict to the coordinator before dispatching the affected work.

For the current CLI, export the readable graph with `printf '%s' '{"mode":"forest","history_limit":0}' | tix export jsonld -`. Check integration against the merge commit on the target branch. Record unverifiable milestones as unknown. When a producer revision changes after review or a proposed edge is rejected, repeat the affected portion of the review.

While a hard prerequisite is awaiting acceptance, coordinate a pause of generic claimers for the affected queue. Dispatch confirmed independent tickets by ID with `tix claim ID`. This is a coordinator convention until the server enforces phase gates. Send supported ticket proposals with `tix suggest` for independent approval and record other graph changes with the authorized coordinator.

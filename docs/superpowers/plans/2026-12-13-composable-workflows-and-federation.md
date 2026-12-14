# Tixology composable workflows and federation

**Proposed implementation plan · 13 December 2026**
Baseline [822ebf41](https://github.com/Epiphytic/tixology/commit/822ebf41ec184afc9d7f649b3a3d22920dc2caeb). This plan changes no runtime defaults. The phase letters are local to this initiative.

A project should be able to run a pool of workers, review an exact change and
ship it under its own rules. It must be possible to do all three with one model,
one private server and no public registry. An organization can later share
selected packages and findings with other organizations.

Start with one observable outcome. Install the plugin globally. Run an ordinary
interactive session and one assigned builder on the same machine. Stop the
builder in the middle of a change. Resume it once, hand its work to a reviewer
and start an unrelated ticket with clean context. The interactive session must
remain untouched. This is the first release candidate for the worker changes.

[Execution order, live rehearsal and recovery](2026-12-13-composable-workflows-and-federation/orchestration.md) covers the 30 implementation tickets.

## Design modules

1. [Worker lifecycle and recovery](2026-12-13-composable-workflows-and-federation/workers.md) covers assignments, stops, checkpoints, budgets and cleanup.
2. [Packages, evidence and delivery](2026-12-13-composable-workflows-and-federation/delivery.md) covers composition, governance, PRs, releases and deployments.
3. [Measurement and optimization](2026-12-13-composable-workflows-and-federation/optimization.md) covers attribution, experiments and publication candidates.
4. [Registries and federation](2026-12-13-composable-workflows-and-federation/registries.md) covers local operation, optional exchange and replication.

## What exists at the baseline

| Area | Evidence and boundary | Decision |
| --- | --- | --- |
| Agent execution | [Plugin](../../../integrations/agent-turn/README.md), [worker loop](../../../integrations/agent-turn/scripts/worker_loop.py) and [turn delivery](../../../integrations/agent-turn/scripts/turn-update.py) already cover bound intake, waiting, delivery and completion checks. The plugin documents Codex, Claude Code and Antigravity. | Extend the launcher and loop. Qualify each real host separately. Add OpenCode. |
| Scheduling | The [phase scheduling preview](../../workflow/phase-schedule.md) already accounts for enclosing limits, stage order, aging and expired leases. | Preserve atomic admission. Add role selection across assignments and a shared cost and progress ledger. |
| Packages | The [catalog](../../../crates/workflow/README.md) supports Turtle packages, local pins and consent. [Managed activation](../../workflow/w2b-managed-activation.md) checks qualification evidence. Some profiles are previews. | Compose compatible contracts and qualify the resolved set. Never infer live admission from successful parsing. |
| Reviews and integration | [Review evidence](../../../crates/domain/src/workflow_reviews.rs) checks the event, base, head and digest. [Handoff recovery](../../workflow/w2c-handoff-recovery.md) exercises optional approval. [Merge proofs](../../workflow/w2d-merge-proofs.md) cover a specific integration path. | Reuse the checks. Add provider attestations, scored policy decisions and project executors. |
| Release | [PR #349](https://github.com/Epiphytic/tixology/pull/349) merged at 99a5d302. [v1.36.0](https://github.com/Epiphytic/tixology/actions/runs/49183392091) exercised the split suite and publication. | Reuse manual preparation and labeled release PRs. Keep one publisher for each version. |
| Measurement | The [Phase V review](../../../qa/phase-v-review.md) matched 62 completed builds to 807 transitions. The separate CLI sample lacked host and phase attribution. | Include abandoned attempts and join receipts before using costs to rank workers. |
| Verification | The [Lean model](../../../crates/workflow-lean/README.md) uses the validated package and compares selectors. [Replay checks](../../workflow/rollout-replay.md) test fresh clients. | Extend the model for policy and budget invariants. Retain host tests for external effects. |
| Exchange | [Repository sync](../../../deploy/cloudflare/sync_repository_ontology.py) compares manifest, graph and remote digests. [RDF mirroring](../../ontology/specification/rdf-publication.ttl) tracks scoped revisions. [Identity federation](../../../crates/native/src/federation.rs) handles identities. | Reuse graph and identity primitives. Define a separate protocol for signed registry objects, trust and distribution. |

## Delivery order and acceptance

Each row describes a group of related changes. Split it into small reviewed PRs.
Before opening a tix, search existing work by capability, incident and artifact.
Attach new evidence to an existing tix when its acceptance condition is the same.

| Phase | Depends on | Deliverable and observable exit condition |
| --- | --- | --- |
| A | Baseline | Gate every hook and mod. Unassigned sessions have zero workflow effects. A stale assignment cannot touch its successor. |
| B | A | Run the lifecycle on all four hosts. Demonstrate same-ticket recovery, fresh context across tickets and idle waiting without model calls. |
| C | A, B | Assign roles dynamically. Two competing schedulers respect one shared budget. A stalled ticket escalates once and other work proceeds. |
| D | Baseline | Resolve packages into a reproducible lock. Reject cycles, ambiguous providers and undeclared authority. Reproduce a previous installation offline. |
| E | D | Connect existing reviewers and CI. Verify signed results against exact inputs. Reject stale, duplicated and unauthorized evidence. |
| F | D, E | Evaluate absolute targets, net gains, regression limits and governance. Rust and Lean agree on the covered decisions. An amendment cannot approve itself. |
| G | C, E, F | Exercise merge, release and deployment separately. Recover a lost response after each action without repeating it. |
| H | A, D | Correlate attempts, events and outcomes. Show missing data explicitly. Start collecting the minimum fields in A. |
| I | F, H | Replay a proposed change, test the quality ratchet, conduct a bounded trial and demonstrate rollback. A separate authority approves adoption. |
| J | D, F | Install a private registry. Publish, search and install a package with outside connectivity disabled. |
| K | J, I | Publish an approved finding and consume it on a second independent service. Reject an unauthorized publication. |
| L | K | Test three registries, selective replication, revocation, disconnected recovery and a cycle. No implicit third-party trust. |

Start A and D independently. Introduce H as soon as assignment IDs and package
digests exist. J can proceed without the optimizer. K uses I for its first
example of a shared finding. Keep worker, delivery and registry rollouts
independent so a federation outage cannot stop local development.

## Qualification and rollout

- Write the failing behavior test first. Record the current release, host and fixture.
  Check the success path, duplicate delivery, competing claims, lease expiry,
  stale revisions, lost replies and restart with fresh context.
- Run shared state transitions on SQLite and local workerd. Compare receipts,
  queue membership and retained resources. Run the applicable installer,
  upgrade, rollback, plugin, handoff and ontology tests. Run `make check`,
  `make profile` and the [pinned Lean checks](../../../crates/workflow-lean/README.md)
  before a phase release. Publish the revision, commands, environment, sample
  sizes, failure logs, timings, memory and storage results.
- Use a disposable project first. Demonstrate an upgrade with an active claim
  and a rollback with a pending handoff. Retain the previous package until
  dependent sessions end. Do not copy credential configuration.
- Start with one worker. Require at least 30 minutes of healthy operation and
  evidence of useful transitions before increasing capacity. Pause admission on
  duplicate starts, lost receipts or unauthorized activity. Reconcile outstanding
  effects and restore the previous pin before resuming.
- Use qualified components to build subsequent phases. Keep an independent
  recovery path. Require a review of the actual diff, current specification and
  history graphs, recorded test results and a cleanup receipt at each closeout.
  Retire temporary files and worktrees after their last user exits.

## First implementation PRs

1. Inventory every host entry point in the [operating inventory](../../../crates/workflow/operating-inventory.md).
   Add failing unassigned, stale-role and concurrent-session fixtures. Implement
   the common activation check in the plugin and test upgrades in place.
2. Extend the [worker loop](../../../integrations/agent-turn/scripts/worker_loop.py)
   with a deterministic Stop decision and a durable checkpoint. Demonstrate
   recovery in a fake host, then in Codex and Claude Code.
3. Add Antigravity and OpenCode contract tests. Publish the supported host
   versions and fallback behavior. Enable a host only after a real trial.
4. In parallel, define two composable packages using the existing catalog.
   Lock and qualify a development-to-review handoff. Use that example for E and F.

Before each phase, verify current ports and provider versions against the
target repository. The scores, budgets and rollout thresholds below are
starting recommendations. Each project owns its approved policy.

# Agent activity dashboard implementation plan

**Goal** — From a phase, drill into a task, the Codex or Claude Code run claiming it, and its worktree. See the latest accepted comment, Git activity, and recent file changes while work is underway. Preserve the history after reassignment or worktree removal.

**Architecture** — Tixology serves scoped, append-only action records alongside its existing task, claim, and comment APIs. A local Rust collector observes each enrolled worktree. A loopback dashboard combines server records with local Git status. Collection and delivery run outside the agent’s critical path.

**Roadmap placement** — Start after Phase P. This track can run alongside Phase 0 and the knowledge-graph phases. Its measurements can feed Phase V. This plan proposes no new dependency for the existing roadmap.

## Evidence contract

- Join observations by project, task, claim generation, agent public identity, run ID and opaque worktree ID. Record host, parent run when known, observation time, server receipt time, stable event ID and server cursor. A resumed claim can have several runs. Keep local absolute paths and process IDs local.
- The launcher can attest that it observed a particular host or command. A file watcher can establish that a path changed in a worktree. A signed submission identifies its reporter. Preserve those distinctions in the UI.
- Actions are informational. Appending an action cannot edit instructions, acknowledge a revision, change ownership, renew a lease or complete a task. Comments retain their existing authorship, delivery and approval rules.
- Store only allowlisted fields. Omit raw command arguments, remote URLs, environment variables, file contents, diffs and prompt text. Respect Git ignore rules by default and add explicit exclusions for credentials, collector state, build products and private paths. Apply path protections to rename destinations too.
- Follow the repository’s TDD and phase review process. For each slice, record the failing test, verify the implementation, review with Claude, and update the specification and history evidence. Use real native SQLite and local workerd when the service changes.

## Decisions from design review

1. **Authority and replay.** Register a fresh random run ID, bound immutably to the authenticated agent, project, task, worktree and active claim generation. Use the existing signed request over the exact route and body. Each append rechecks identity, current grant and active lease. The grace period for new writes after reassignment is zero. Accepted history remains readable under current task-read authority; unsent events remain labelled local until retention expires. A retry by the original signer can recover its existing receipt only with current read access. Key deduplication by (project, run ID, event ID); compare a canonical content digest and return 409 on mismatch. Returning a duplicate receipt never authorizes a new append.
2. **Ordering and retention.** Page by server insertion order using an opaque cursor bound to the task and filter; recheck read scope on every page. Keep observation time separate and flag clocks over five minutes ahead. Test 1,000 equal timestamps paged seven at a time. Start with 64 KiB per signed envelope, 128 events per batch, 100 per page, 25 MiB per task and 256 MiB per project. Enforce quotas atomically and return a typed capacity error. Expire evidence after 90 days by default; allow scoped operator purge, including replay receipts, and require an explicit resync for expired cursors. Reject retries outside the published retention window; purging an active run retires its append namespace. Use bounded tombstones until stale retries can no longer enter. Verify expiry, purge and concurrent quota enforcement on both hosts.
3. **Delivery and attribution.** Registration is the first locally queued record. Start the host without waiting for network I/O; send registration before its actions. A later session may drain only still-authorized events for its signer. Put the outbox outside Git (directory 0700, database 0600); cap it at 16 MiB and seven days per worktree. Coalesce overflow into a coverage-gap count and interval, including when offline. Cut batches at the local claim-transition sequence; label delayed or ambiguous observations. When sessions overlap, mark worktree-only observations unattributed rather than guessing an actor. Subagent identity needs a distinct observed run.
4. **Worktree capture.** Persist a random enrollment ID across worktree moves and allocate a new ID when a path is reused. Prefer session-scoped Git instrumentation. Preserve existing hook chains and shared config; if reliable capture is unavailable, report a gap. Cover parallel commits, deleted refs, repository-shared refs, and external commands. Send object IDs and allowed ref names; omit commit messages, email addresses and literal hostnames. Validate repository-relative paths; reject escapes, redact excluded rename endpoints and preserve case and distinct filenames even on filesystems with different Unicode normalization. Never read through a symlink to collect a target path or contents.
5. **Viewer boundary.** Use a separate viewer credential scoped to reads. Authorize the task before joining local Git data or listing an agent, and hide local data if access cannot be verified. Bind to loopback only, validate Host and Origin, disable cross-origin reads and exchange a single-use launch secret for an HttpOnly SameSite=Strict cookie. Remove the secret from the address bar, suppress referrers, use a restrictive CSP and render paths, refs and comments as text. Test foreign origins, untrusted text and hidden sibling tasks. “Accepted comment” means persisted by the service. Action inserts never wake task-claim watchers. Unknown action versions render as unknown.
6. **Qualification.** Each owning ticket includes its numbered review decisions above. Exercise wrong owner, stale generation, altered replay, revoked reader between pages, disconnected registration, concurrent worktrees, and a killed collector. Record latency and coverage gaps for all three views. Tune collection limits using phase 6 evidence.

## Delivery phases

### 1. Record actions against a claim

- [ ] Implement server-side run registration as a separate authenticated operation. Store the immutable binding under a unique project/run key; re-registration of the same binding returns its receipt, and any mismatch returns 409. Test concurrent registration and forced reassignment. The append transaction verifies signer, grant, active lease, run binding and generation, checks capacity and inserts rows together.
- [ ] Implement Decisions 1 and 2 in this slice, including receipts, quotas, retirement, expiry, scoped purge and cursor resync. Each batch targets one registered run. Validate the whole batch and commit atomically. Accepted duplicates return their original cursors in input order; any conflicting ID, malformed record, permission failure or quota overflow rejects the batch without storing new records or consuming quota. Count only new rows against capacity.
- [ ] Use SHA-256 over RFC 8785 canonical JSON of all validated client fields, including the full binding, event ID, observed time, type, version and payload. Exclude transport signatures and server-assigned time, cursor and flags. Strictly validate allowlisted fields and relative paths on the server; reject unknown input types, versions or fields. Older readers can still display an unknown stored version without exposing its raw payload. Test mixed batches, quota rollback and canonical-equivalent key ordering on both hosts.
- [ ] Add an action table and migration in the shared domain and host storage paths. Model run start/end, Git ref update, Git command, file batch, and coverage gap as versioned event types.
- [ ] Add authenticated append and cursor-paginated read operations under a task. Derive the reporting principal from the signed request. Check the claim generation and reporter authority on append, and current task-read scope on every page. Add CLI access, proposed as `tix actions list TASK`.
- [ ] Give identical retries one visible record. Reject reuse of an event ID with different content. Bound request size, batch size and page size; define deterministic pagination when observations share a timestamp.
- [ ] Test wrong signer, wrong project, revoked read, forced reassignment and retry-after-acceptance on both hosts. Prove that adding an action leaves the ticket revision unchanged.

### 2. Connect hosts, claims and worktrees

- [ ] Extend the agent-turn launcher and supervised worker loop to register each run after claim binding and before host work. Persist only a public worktree identifier on the service. Resolve it locally with Git worktree metadata.
- [ ] Queue events in a bounded private local outbox with immutable claim bindings. Flush at handoff, completion and shutdown. Reuse the preflighted signing session; collection must never cause a mid-turn credential prompt. Mark rejected or undeliverable events locally with the reason.
- [ ] An accepted duplicate may be acknowledged after reassignment. A previously unseen event whose write authority has expired stays visible as undelivered in its original local timeline. Never retag it with the new claimant. Flush pending records before voluntarily releasing a claim, with a bounded wait.
- [ ] Test a worker crash, host restart, concurrent worktrees, unavailable server and removed worktree. Show last-seen time and unknown activity when exit evidence is missing.

### 3. Capture Git evidence

- [ ] Capture ref changes with old and new object IDs, full ref, resulting HEAD and observation time. Preserve author/commit timestamps separately when applicable. Test commits, amend, reset, checkout, detached HEAD and branch deletion.
- [ ] Instrument Git commands launched through the enrolled agent environment, including reads and failures. Record only operation, outcome, elapsed time, ref and resulting HEAD. Link command and ref observations when correlation is reliable.
- [ ] Preserve existing hooks and custom hook configuration. Keep a distinction between a worktree’s HEAD and refs shared by all linked worktrees. Record uncertain attribution once at repository scope or as an explicit gap.
- [ ] Verify ordinary Git behavior with the collector unavailable. Show the capture boundary for external commands that leave no observable ref change.

### 4. Batch file activity

- [ ] Watch the enrolled worktree. Coalesce create, modify, rename and delete observations by path. Default to 10 seconds, with repository configuration overriding the user-global setting. Validate the interval and report the effective value.
- [ ] Suppress empty batches. Flush at claim transitions even if the timer has not fired. Handle atomic-save renames, large bursts, missing rename pairs, watcher overflow and restarts. Mark gaps instead of inventing missing history.
- [ ] Use a fake clock to verify overrides, repeated saves, exclusions, bounded batches and an A-to-B handoff midway through one interval. Exercise real filesystem notifications on Linux and macOS.

### 5. Ship the local dashboard

- [ ] Add a local entry point, proposed as `tix dashboard`. Bind to loopback, protect the local session, and serve read-only data through the local process. The browser never receives the signer or lease.
- [ ] Phase view shows dependencies, blocked prerequisites and counts. Task view shows claimant, claim generation, last activity and latest server-accepted comment with author and time. Agent view shows host, current task, worktree, branch/HEAD, recently touched paths and commits. Keep historical runs after cleanup.
- [ ] Use existing task watches to invalidate status. Fetch comments and actions by cursor and catch up after reconnect. Poll only visible views initially. Keep pending local reports distinguishable from server-accepted evidence, and surface stale data. Timeline filters select comments, Git or file changes.
- [ ] Verify that a reader with access to one subtree cannot infer hidden tasks, agents, counts or paths through the dashboard. Verify removed worktrees, detached HEAD, parallel agents and missing instrumentation.

### 6. Qualify the complete workflow and roll it out

- [ ] Start fresh Codex and Claude Code workers on distinct claims and worktrees. Have one edit and commit, accept a comment while the task remains claimed, and hand off to a second task before its file timer fires. Disconnect and reconnect the collector. Assert exact attribution, ordering and one visible copy of each accepted action.
- [ ] Compare Git latency, watcher CPU/RSS, bytes per minute, event lag, reconnect time and outbox growth with collection off and on. Measure idle, normal editing, and generated-file bursts. Record commands, workload sizes and measured results before selecting rollout limits.
- [ ] Enable on this repository first. Verify that the installed plugin matches the tested version and that the dashboard can lead a reviewer from a real phase to an active worktree, its latest accepted comment and the commit containing an observed change.

**Suggested first PR** — Phase 1 only. Its acceptance demonstration is a signed action submitted twice, read once through the CLI on both backends, visible only to authorized readers, with the ticket revision unchanged. Phases 3 and 4 can proceed independently after phase 2.

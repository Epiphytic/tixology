# Autonomous Agent Fleet Architecture (`autonomous-agent-fleet-v2`)

This document is the ratified architecture for phase `autonomous-agent-fleet-v2` (task `AAF-01`, `plan-3bb78f8fc793bdb9af05d08bb6ee30f95dc1f177ede69f4066cb44593ed70b76`).
It defines each autonomous fleet role, its cryptographic signer boundary, its least-privilege grants, its network and host perspective, its queue and handoff contract, and the complete Rust crate reuse map built on `rust-cli-platform-v2`.

> **Implementation status marker:** Sections 2 through 5 distinguish **Shipped today** capabilities (verified on commit `307e6aa36bbf76106de3bc593b5e3f1617f05d7a`) from **Planned (`AAF-02`..`AAF-07`)** deliverables. Nothing labeled Planned is claimed to be wired or enforced today.

## 1. Purpose, baseline, and platform invariants

This design builds directly on commit `307e6aa36bbf76106de3bc593b5e3f1617f05d7a` (`origin/main`).
PR #806 (`pcr-03`, merged `2026-12-25T13:18:01Z`) and PRs #801 through #806 are merged.
All `RCP-01` through `RCP-13` deliverables from [rust-cli-platform-v2.md](rust-cli-platform-v2.md) are shipped.

Four hard invariants govern `autonomous-agent-fleet-v2`:

1. **Zero routine controlling-session involvement** *(target state across `AAF-02`..`AAF-07`)*: Normal delivery runs end-to-end across specialized autonomous Rust agents and the Fleet Orchestrator. Production deployment outside GitHub Release publication remains an explicit operator-authorized action (see Section 3.5).
2. **Strict cryptographic signer separation**: Each autonomous role uses a distinct BIP-340 Nostr signer identity (`crates/identity/src/lib.rs`, `NostrSigner`) with least-privilege Tix project grants (`crates/domain/src/authority.rs`) and managed-authority permissions (`crates/identity/src/managed_authority.rs`).
3. **Rust-native execution target and current Python disclosures**: Autonomous roles must not depend on Python scripts slated for retirement in `pcr-04` (18 cloud and sandbox CLI wrappers) or `pcr-05` (14 cross-imported CI migration scripts in `docs/architecture/python-migration-inventory.json`; the 5 incomplete migration drivers noted in history are follow-up parity work, not 5 additional scripts). Every role targets native Rust crates or real `tix` CLI subcommands (`tix ci`, `tix ci review`, `tix ci review tick`, `tix pool`, `tix ontology`, `tix turn`, `tix review`, `tix doctor`, `tix config`, and `tix plugin`). Note that `ci_ops_cmd::CiOpsCommand` is mounted with `#[command(flatten)]` inside `crates/cli/src/ci_sign.rs`, so there is **no** nested `ops` subcommand under `tix ci`.
   - **Current release-path Python dependencies (not yet retired):** `bundle_plugin` (`crates/ci-ops/src/release_publish.rs`) runs `python3` on `.github/scripts/bundle_codex_release.py`, and release statement export/verification runs `python3` on `.devcontainer/tix-ci/release/statement.py`; neither script is in `pcr-04` or `pcr-05`. Replacing both scripts with native Rust and removing them is assigned to **`AAF-04`**.
   - **Current ontology batch publisher Python dependency (R4, not yet wired in CLI):** `tix ontology batch tick` and `tix ontology batch flush` currently exit with status 2 (`"ontology batch tick/flush requires a live signed coordinator publisher (not wired into CLI); refusing to mutate receipt.json"`, `crates/cli/src/ontology_cmd.rs:108-112`). Only `tix ontology batch status` runs today; the working publisher is still `deploy/cloudflare/ontology_batch.py`. Wiring the live signed Rust coordinator publisher into `tix ontology batch tick` and `flush` is assigned to **`AAF-03`**.
4. **Unified RCP-13 reviewer location**: The `RCP-13` ticket (PR #799) did not create a separate `crates/reviewer` crate. Instead, it unified ticket review inside Layer 2 `crates/ci-ops/src/review.rs` running directly on `crates/ci-ops/src/driver.rs` (`tix ci review` / `tix ci review tick`, wired in `crates/cli/src/ci_sign.rs` and `crates/cli/src/ci_ops_cmd.rs`, with Layer 1 types in `crates/identity/src/evidence/checks.rs`). Today this engine consumes **only** `Check::PrReview` (`pr_review`) over `CiServerClient` — it has **no** `detached-review-v1` adapter. `autonomous-agent-fleet-v2` extends this existing engine (adapter assigned to **`AAF-03`**) and does not create a duplicate `crates/reviewer` crate.

## 2. Interactive controlling session boundary

The interactive controlling session exists only for governance, ingestion, policy, and operator-authorized production deployment.
It does not execute routine delivery work once `AAF-02`..`AAF-07` ship.

### Allowed responsibilities *(target state)*

1. Perform ticket/ontology ingestion: create, accept, prioritize, organize, and connect Tix tickets, epics, phases, and dependencies (`tix create`, `tix accept`, `tix priority`, `tix phase`, `tix graph`).
2. Curate repository ontology structure, vocabulary (`docs/ontology/vocabulary.ttl`), and major architectural decisions.
3. Update `AGENTS.md`, `.tixology/config.toml` defaults, workflow package activations, and human-condition or production-release authorization policies.
4. Resolve explicit human-condition gates, high-severity escalations filed by the Agent Doctor or Fleet Orchestrator, and explicit operator-authorized production deployments.

### Prohibited responsibilities *(owned by the autonomous fleet once `AAF-02`..`AAF-07` ship)*

- Claiming or implementing delivery tickets, reconciling `docs/ontology/` on the feature branch, and opening the draft/ready PR before `submit` (owned by `Builder`, shipped substrate; scoped PR-create token & fleet wiring `AAF-05`).
- Running code or ontology reviews (owned by `Independent Reviewer`; `Check::PrReview` shipped in `RCP-13`, `detached-review-v1` adapter planned in `AAF-03`).
- Applying review fixes on `requeued` tickets carrying `builder_feedback`, updating the PR and `docs/ontology/` before re-review, and resubmitting fresh SHAs (owned by `Review-Fix, PR, and Ontology Prep Agent`, planned in `AAF-02`).
- Polling `accepted` queue entries, executing head-conditional merges (`--match-head-commit`), running post-merge Dev ontology batch publication (once wired in `AAF-03`), worktree cleanup, and detached-review closeouts, holds/resumes, retirements, or `invalidate_acceptance_and_requeue` (owned by `Detached-Review Integrator`, planned in `AAF-03`).
- Preparing `releases/vX.Y.Z.md` PRs, validating release attestations, or publishing GitHub releases (owned by `Isolated Release Agent`, planned in `AAF-04`).
- Managing worker slot lifecycles, restarts, heartbeats, exact-ID `requeued` / resumed-hold routing, issuer-key custody, or fallback dispatch (owned by `Fleet Orchestrator`, planned in `AAF-05`).
- Running periodic health sweeps, lease-expiry reconciliations, or filing redacted harness-bug findings (owned by `Agent Doctor`, planned in `AAF-06`).

```mermaid
flowchart TD
    CS["Controlling Session (ticket/ontology ingestion, AGENTS.md, policies, prod deploy auth)"]
    FO["Fleet Orchestrator (tix-agentd, secret://roles/fleet-orchestrator, AAF-05)"]
    B["Builder (secret://roles/builder/slot-N, shipped substrate + PR-create token in AAF-05)"]
    R["Independent Reviewer (RCP-13 Check::PrReview + AAF-03 detached adapter, secret://roles/reviewer)"]
    RF["Review-Fix / PR / Ontology Prep Agent (secret://roles/review-fixer, AAF-02)"]
    DI["Detached-Review Integrator / Merge / Closeout (secret://roles/detached-integrator, AAF-03)"]
    REL["Isolated Release Agent (secret://roles/release-agent, isolated egress, AAF-04)"]
    DOC["Agent Doctor (secret://roles/agent-doctor, read-only + SUGGEST findings, AAF-06)"]

    CS -->|"ingested tasks and policies"| FO
    FO -->|"exact-ID dispatch (ready / resumed hold)"| B
    FO -->|"exact-ID dispatch (requeued + builder_feedback)"| RF
    B -->|"branch pushed, PR open, ontology reconciled, exact SHA submitted"| R
    R -->|"changes_requested (requeued + builder_feedback)"| FO
    RF -->|"fixed SHA on open PR with ontology reconciled"| R
    R -->|"accepted ReviewRecord on exact PR head SHA"| DI
    DI -->|"post-accepted head change: invalidate_acceptance_and_requeue (AAF-03)"| FO
    DI -->|"--match-head-commit merge, ontology batch publish (AAF-03), cleanup, closeout receipt"| FO
    FO -->|"phase-release boundary"| REL
    REL -->|"releases/vX.Y.Z.md PR via Check::PrReview (no CLAIM)"| R
    R -->|"pr_review accepted on notes PR"| DI
    DOC -.->|"periodic + deterministic-state backstop"| FO
    DOC -.->|"read-only audit"| B
    DOC -.->|"read-only audit"| R
    DOC -.->|"read-only audit"| RF
    DOC -.->|"read-only audit"| DI
    DOC -.->|"read-only audit"| REL
    DOC -.->|"SUGGEST harness_bug proposals"| CS
```

## 3. Autonomous fleet roles and cryptographic separation boundaries

Every role operates with an isolated BIP-340 Nostr signing key referenced by `secret://roles/...` and resolved at runtime.
No role shares a signing session or secret key with another role.

### Master role separation matrix

Every granted action below matches the server tree rules in `crates/domain/src/authority.rs:593-598` and `crates/domain/src/deployment.rs:471-481`:
- `/task/` roots allow `{READ, WRITE, CLAIM, SUGGEST, APPROVE, SECRETS_MANAGE}` (never `APPEND`).
- `/spec/` roots allow `{READ, WRITE, SUGGEST, APPROVE}` (never `CLAIM` or `APPEND`).
- `/history/` roots allow `{READ, APPEND}` (never `SUGGEST`, `WRITE`, `CLAIM`, or `APPROVE`).

| Role | Status | Signer secret ref and boundary | Tix project grants (`crates/domain/src/authority.rs`) | Managed authority (`crates/identity/src/managed_authority.rs`) | Network and host perspective | Queue and handoff contract |
| --- | --- | --- | --- | --- | --- | --- |
| Builder | Shipped substrate; scoped PR-create token & fleet wiring planned (`AAF-05`) | `secret://roles/builder/slot-<N>`; disjoint per slot and from all other roles | Granted: task `READ`, `CLAIM`; spec `READ`; history `READ`. Denied: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST` | `Observe`, `Message`, `Execute` on `urn:tixology:managed:resource/slot-<N>` | Private worktree or sandbox (`devcontainer`, `localvm`, `kubernetes`, `gcp`); scoped short-lived PR-create token via `SecretFrame` (branch push + draft/ready PR open/update only; zero merge/approve/release egress); checked-in `.tixology/config.toml` sets `placement = "local"` | Receives exact-ID dispatch from Orchestrator for fresh `ready` tickets and resumed holds without `builder_feedback` (never unpinned `claim-next` against `requeued`); edits code + `docs/ontology/`, pushes branch and opens PR **before** `release_for_detached_review`; exits cleanly |
| Independent Reviewer (`RCP-13`) | `Check::PrReview` shipped; `detached-review-v1` adapter & disposable checkout planned (`AAF-03`); issuer/listener split planned (`AAF-05`) | `secret://roles/reviewer` (`[listeners.review].signer_ref`); disjoint from `owner`, fixer, integrator, release, orchestrator, doctor (today `PluginReviewDriverHost` also holds `issuer_secret_hex` — split to Orchestrator in `AAF-05`) | Granted: task `READ`, `APPROVE`; spec `READ`; history `READ`. Denied: `CLAIM`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST` | `Observe`, `Execute` on disposable checkout or sandbox container (planned `AAF-03`) | Clean checkout validated by `verify_git_workspace` (root, `HEAD`, `HEAD^{tree}`, cleanliness, index flags only; does **not** enforce read-only/disposable today; config sets `placement = "local"`); zero write access to builder worktrees, GitHub remotes, or deploy targets | Today consumes `Check::PrReview` via `tix ci review tick` (`CiServerClient`), including `releases/vX.Y.Z.md` PRs. Planned (`AAF-03`): adapter consumes `awaiting_review`, runs reviewer, signs deterministic `ReviewRecord`, commits `accepted` or `changes_requested` |
| Review-Fix, PR, and Ontology Prep Agent | Planned (`AAF-02`) | `secret://roles/review-fixer`; disjoint from Builder, Reviewer, Integrator, Release Agent | Granted: task `READ`, `CLAIM`; spec `READ`, `SUGGEST`; history `READ`. Denied: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND` | `Observe`, `Message`, `Execute` on per-PR worktree | Isolated linked worktree; egress limited to Tix dev service and GitHub PR API (branch push and PR update only; zero merge token) | **Sole owner** of `requeued` tickets carrying `builder_feedback` (routed by exact ticket ID from Orchestrator); applies fixes, updates open PR and `docs/ontology/` (spec via `Mode::Proposal` `SUGGEST`, history as Git edit only), runs tests + Lean drift check, resubmits fresh SHA for independent review (never self-approves, consumes `accepted`, or merges) |
| Detached-Review Integrator | Planned (`AAF-03`) | `secret://roles/detached-integrator`; server forbids equal `owner` or `reviewer` principal | Granted: task `READ`, `WRITE`; spec `READ`, `WRITE`; history `READ`, `APPEND`. Denied: `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, `SUGGEST` | `Observe` only (plus scoped merge token via `SecretFrame` for `--match-head-commit` merge) | Read-only mirror verification plus short-lived scoped GitHub merge token strictly for head-conditional merge on accepted SHAs; zero cloud deploy or release tag credentials | Polls `detached_review_queue` for `accepted` (`owner != principal && reviewer != principal`) and `held` (`next_owner = principal`); executes `--match-head-commit` merge, post-merge ontology batch publish (planned Rust CLI wiring in `AAF-03`), worktree cleanup, `tix review closeout` / `resume` / `retire`, or planned `invalidate_acceptance_and_requeue`; also merges accepted `releases/vX.Y.Z.md` PRs |
| Isolated Release Agent | Planned (`AAF-04`) | `secret://roles/release-agent` plus isolated release tag signing key; disjoint from all other roles | Granted: task `READ`, `WRITE` (release tracking tickets only); spec `READ`; history `READ`. Denied: `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST` | `Observe`, `Execute` on dedicated release host or fenced VM/namespace | Dedicated release host, isolated LocalVM, or egress-fenced namespace; egress limited to `epiphytic/tixology` (positive allowlist planned in `AAF-04`) and Tix verification endpoints; no production deploy authority | Runs `release_prepare` and `release_publish` at merged `phase-release` boundaries; opens `releases/vX.Y.Z.md` PR via `Check::PrReview` (`RCP-13`, no `CLAIM`) routed to Reviewer then Integrator; verifies 4-target attestations and adoption |
| Fleet Orchestrator | Planned (`AAF-05`) | `secret://roles/fleet-orchestrator`; owns `DurableAuthority`, `CheckpointAnchor`, and planned `issuer_secret_hex` custody split from `PluginReviewDriverHost` | Granted: task `READ`, `WRITE`, `CLAIM` (delegable `READ` and `CLAIM`); spec `READ` (delegable); history `READ` (delegable). Denied: `APPROVE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST` | `Observe`, `Lifecycle`, `Configure`, `Provision`, `Delegate` | Long-lived host daemon `tix-agentd` managing local worktrees, sandboxes, and cloud capacity | Runs slot admission, delegable enrollment grants (`read` + `claim`), exact-ID routing of `requeued` (with/without `builder_feedback`), lease supervision, crash recovery, bounded fallback dispatch, `require_reassignment`, and `held` escalation |
| Agent Doctor | Planned (`AAF-06`) | `secret://roles/agent-doctor`; read-mostly diagnostic identity disjoint from all delivery signers | Granted: task `READ`, `SUGGEST`; spec `READ`; history `READ`. Denied: `CLAIM`, `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND` | `Observe`, `Transcript`, `Screen` (read-only inspection) | Independent read-only observer host with no Git write, PR merge, slot custody, or cloud deploy credentials | Planned periodic + deterministic-state backstop (distinct from current `hourly_watchdog.rs` `/cron-check.py` crontab manager); classifies `external_failure` vs `harness_bug`; self-files redacted `SUGGEST` investigation proposals via `capture_finding` |

### 3.1 Builder (`role: builder`) — *Shipped substrate; PR-create token & fleet wiring planned (`AAF-05`)*

- **Signer boundary**: Each slot uses a dedicated BIP-340 key (`secret://roles/builder/slot-<N>`). One private signing session binds to one enrolled worktree. A slot never reuses another slot's key.
- **Least-privilege grants (R3)**: `READ` and `CLAIM` on its assigned `/task/<phase>/` branch (task roots never carry `APPEND` — `crates/domain/src/authority.rs:593-598`, `crates/domain/src/deployment.rs:471-481`), plus `READ` on `/spec/repository/` and `/history/repository/`. It cannot invoke `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, or `SUGGEST`. Progress updates use claim-bound turn updates (`update_turn`, which requires only `CLAIM`, `READ`, and the live lease) and the `detached-review-v1` handoff payload.
- **Scoped PR-create capability (R2)**: Receives a short-lived GitHub token via `SecretBinding`, `SecretFrame`, and `SecretRecipient` allowing **only** feature-branch push and draft/ready PR creation or update (zero merge, approval, or release permissions). This ensures even the direct-accept path arrives at Independent Reviewer and Detached-Review Integrator with an already-open PR and reconciled `docs/ontology/` on the exact submitted SHA.
- **Managed authority**: `Observe`, `Message`, and `Execute` scoped to `urn:tixology:managed:resource/slot-<N>`.
- **Network and host perspective**: Runs inside an isolated private worktree or configured sandbox (`DevcontainerPlugin`, `LocalVmPlugin`, `KubernetesPlugin`, or `gcp`) admitted by `admit_local_placement` in `crates/config-core/src/placement.rs`. The checked-in `.tixology/config.toml` currently configures `placement = "local"`. It has no merge credentials and no production deploy egress.
- **Queue and handoff contract (B4 + F2 routing rule)**: Receives **exact-ticket-ID dispatch** from the Fleet Orchestrator for fresh `ready` tickets and resumed holds (tickets returned to `requeued` by `resume` with no `builder_feedback`). Because unpinned `tix claim-next` only excludes `BUSY` states and `detached_review_feedback` is visible only after claiming, Builders in fleet mode do **not** run unpinned `claim-next` against queues shared with `requeued` `builder_feedback` tickets. Enforces `path-policy-v1` via `crates/turn-policy/src/path_policy.rs` and `crates/turn-runtime/src/dispatch.rs`. Before calling `release_for_detached_review`, Builder reconciles `docs/ontology/` on the branch, pushes the branch, and opens or updates the PR so the submitted SHA matches the PR head SHA.

### 3.2 Independent Reviewer (`RCP-13`, `crates/ci-ops/src/review.rs`) (`role: reviewer`) — *`Check::PrReview` shipped; detached adapter & disposable checkout planned (`AAF-03`); dual-key split planned (`AAF-05`)*

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/reviewer` configured in `.tixology/config.toml` under `[listeners.review].signer_ref`. The server enforces `reviewer != owner` in `crates/domain/src/task_detached_review.rs` and `Guard::IndependentReviewer` in `crates/workflow/src/lib.rs`.
- **Dual-key custody disclosure (S2)**: Today `PluginReviewDriverHost` (`crates/ci-ops/src/review.rs`) holds **both** `issuer_secret_hex` and `listener_secret_hex` in the same process when calling `sign_ci_assignment`, even though the server (`crates/domain/src/ticket_ci/dispatch.rs`) requires `input.principal != input.issuer_principal`. Splitting issuer custody (held by Fleet Orchestrator `secret://roles/fleet-orchestrator`) from listener custody (held by Independent Reviewer `secret://roles/reviewer`) so one process never holds both private keys is assigned to **`AAF-05`**.
- **Least-privilege grants**: `READ` and `APPROVE` on `/task/` review branches (covering `acquire`, `decision`, `approve_detached_recovery`, and `retire-authorize`), plus `READ` on `/spec/repository/` and `/history/repository/`. It cannot hold `CLAIM`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`, or Git push and merge tokens.
- **Managed authority**: `Observe` and `Execute` scoped to the disposable checkout or sandbox container.
- **Network and host perspective (S3)**: Today `verify_git_workspace` in `crates/ci-ops/src/review.rs` checks only canonical checkout root, `HEAD`, `HEAD^{tree}`, cleanliness (`git status --porcelain --untracked-files=all`), and index flags (`git ls-files -z -v`); it does **not** enforce that the checkout is read-only or disposable. The checked-in `.tixology/config.toml` uses `placement = "local"`. Enforcing read-only/disposable sandbox checkouts using `SandboxPlugin::teardown_by_id` is assigned to **`AAF-03`**. It has zero write access to builder worktrees, GitHub remotes, or cloud deploy targets.
- **Queue and handoff contract (B1)**:
  - **Shipped today (`RCP-13`)**: Consumes **only** `Check::PrReview` (`pr_review`) over the CI protocol using `CiServerClient::{ready, claim, update_state, post_log, submit_receipt, dispatch_status}` via `tix ci review tick` on `crates/ci-ops/src/driver.rs` (`tick`) through `PluginReviewDriverHost`. `qualify` explicitly refuses any check whose kind is not `pr_review`. Neither `crates/ci-ops`, `crates/agentd`, nor `crates/cli/src/ci_ops_cmd.rs` contains any reference to `detached_review` or `detached-review` today.
  - **Planned (`AAF-03`)**: Implement the `detached-review-v1` acquire/decision adapter bridging `detached_review_queue` (`awaiting_review`) -> `PluginReviewDriverHost` -> `decide_detached_review`, injecting the configured Layer 3 `HarnessPlugin` (`claude`, `agy`, `codex`, or `opencode`), validating output via `parse_and_validate_review_output`, `model_matches_pinned`, and `parse_cli_version`, signing a deterministic BIP-340 DSSE `ReviewRecord` via `sign_review_record_deterministic` and `verify_review_record` in `crates/identity/src/evidence/checks.rs`, and committing `accepted` or `changes_requested` against the exact PR head SHA.

### 3.3 Review-Fix, PR, and Ontology Prep Agent (`AAF-02`) (`role: review-fixer`) — *Planned (`AAF-02`)*

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/review-fixer`. Any commit created by this agent **must** receive a fresh Independent Reviewer `ReviewRecord` on the exact new PR head SHA before merge. This agent holds zero `APPROVE` and zero `WRITE` authority, **never self-approves** its own fixes, **never consumes `accepted`** queue rows, and **never self-merges** PRs.
- **Least-privilege grants (R3)**: `READ` and `CLAIM` on assigned `/task/<phase>/` review-fix tasks, `READ` and `SUGGEST` on `/spec/repository/` (for staged specification proposals via `Mode::Proposal` in `crates/domain/src/imports/stage.rs:456`), and `READ` only on `/history/repository/` (`stage_scope` explicitly rejects history proposals at `crates/domain/src/imports/stage.rs:460`: `"RDF proposals require a specification destination"`, so history updates remain Git-branch edits until the Integrator publishes them post-merge). Denied: `APPROVE`, `WRITE` (including direct `Mode::Publish`, `record_task_comment`, and detached closeout), `SECRETS_MANAGE`, `APPEND`, merge tokens, and release tag signing.
- **Scoped GitHub permissions**: Receives a short-lived, PR-scoped GitHub token via `SecretBinding`, `SecretFrame`, and `SecretRecipient` in `crates/identity/src/lib.rs` allowing **only** feature-branch push and PR update (no merge permission).
- **Network and host perspective**: Runs in an isolated per-PR linked worktree. Outbound egress allows only the Tix dev service and the GitHub PR API. It has zero access to release signing keys, Cloudflare production deploy credentials, or Apple notarization keys.
- **Queue and handoff contract (B4 + R1 + R2 + F2)**:
  1. **Sole owner of `requeued` (`changes_requested`) carrying `builder_feedback`**: Dispatched by **exact ticket ID** from the Fleet Orchestrator. Applies fixes, updates the open PR, reconciles `docs/ontology/specification/` and `docs/ontology/history/` on the branch **before** requesting final review, reruns affected tests plus `repository_ontology` and strict `workflow-lean verify-ontology-drift`, and resubmits the exact PR head SHA to the Independent Reviewer.
  2. **Post-`accepted` head change (R1)**: If any rebase, conflict resolution, or ontology edit changes the PR head SHA after `accepted`, the fleet must **not** call `retire` (because `retire` invokes `save_retained_supersession` at `crates/domain/src/task_detached_review/disposition.rs:293`, which records `superseded`/`obsolete`, sets `task_open = 0` at `crates/domain/src/task_resolution.rs:334`, and requires an already-landed replacement commit on trusted `main`). Instead, **`AAF-03`** adds an explicit server transition **`invalidate_acceptance_and_requeue`** (distinct from `retire`/`supersede`) that keeps `task_open = 1`, preserves dependent feasibility, clears the invalidated acceptance, and transitions the ticket back to `requeued` so Review-Fix updates the PR head and obtains a fresh review.

### 3.4 Detached-Review Integrator, Merge, and Closeout Agent (`AAF-03`) (`role: detached-integrator`) — *Planned (`AAF-03`)*

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/detached-integrator`, which must differ from both `owner` and `reviewer`. Server-side enforcement in `crates/domain/src/task_detached_review.rs` (`close_detached_review`) rejects matching principals with HTTP 403 (`row["owner"] == self.req.principal || row["reviewer"] == self.req.principal`). Workflow packages enforce the same rule with `Guard::IndependentIntegrator` in `crates/workflow/src/lib.rs`.
- **Least-privilege grants**: `READ` and `WRITE` on `/task/` (required for `detached_review_queue` `accepted` reads, `record_task_comment`, `closeout`, `resume`, `retire`, and planned `invalidate_acceptance_and_requeue`), plus `READ` and `WRITE` on `/spec/repository/` and `READ` and `APPEND` on `/history/repository/` (required by `crates/domain/src/imports/stage.rs` for post-merge `Mode::Publish` Dev ontology batch publication). Denied: `CLAIM` (cannot author or own tickets), `APPROVE` (cannot review), `SECRETS_MANAGE`, `SUGGEST`, and release or cloud deploy credentials.
- **Managed authority**: `Observe` only for host inspection, plus a short-lived head-conditional GitHub merge token via `SecretFrame` strictly for `--match-head-commit` merges on independently accepted PR head SHAs. Routing merge execution here (instead of Review-Fix) eliminates self-merge (S4a) and keeps `accepted` queue consumption strictly on a `WRITE` principal distinct from `owner` and `reviewer`.
- **Network and host perspective**: Read-only Git mirror for `origin/main` ancestry and squash-merge containment verification, Tix API, and scoped GitHub merge API for the exact accepted SHA. Zero cloud deploy or release tag signing credentials.
- **Queue and handoff contract (R1 + R4 + F3)**:
  1. Polls `detached_review_queue` for `state='accepted' AND owner<>principal AND reviewer<>principal` and `state='held' AND next_owner=principal`.
  2. Verifies signed independent acceptance matching the open PR's exact head SHA, passing required checks, released human-condition gates, and zero active work lease.
  3. Executes head-conditional merge (`--match-head-commit`), confirms `merge_commit` containment on `origin/main`, runs post-merge Dev ontology batch publication (**current gap R4**: `tix ontology batch tick` and `flush` currently refuse with exit 2 because the live signed coordinator publisher is not wired into the CLI — `deploy/cloudflare/ontology_batch.py` is the working publisher today; wiring the live Rust publisher into `tix ontology batch tick` and `flush` is an explicit **`AAF-03`** deliverable), cleans up temporary worktrees (`git worktree remove`), and executes idempotent `tix review closeout` via `crates/cli/src/detached_review_cli.rs`, reading back the signed receipt via `tix review inspect --operation-id`.
  4. When a head change (rebase or ontology edit) invalidates an `accepted` SHA, invokes the planned **`AAF-03`** `invalidate_acceptance_and_requeue` transition (keeping `task_open = 1`). `tix review retire` is reserved strictly for terminal supersession where a completed replacement task or already-landed commit/tree on trusted `main` exists (`save_retained_supersession`, `crates/domain/src/task_detached_review/disposition.rs:293`).
  5. For `releases/vX.Y.Z.md` release-notes PRs (F3), consumes the accepted `Check::PrReview` (`pr_review`) receipt paired with an Orchestrator-dispatched release-notes integration item and executes `--match-head-commit` merge.

### 3.5 Isolated Release Agent (`AAF-04`) (`role: release-agent`) — *Planned (`AAF-04`)*

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/release-agent` plus an isolated release tag signing key consumed by `sign_tag_payload` and verified by `verify_tag_signature` in `crates/ci-ops/src/release_publish.rs`. Neither key is accessible to any other fleet role.
- **Least-privilege grants**: `READ` on `/task/`, `/spec/repository/`, and `/history/repository/`, plus `WRITE` on designated release tracking and verification tickets **only** (required by `record_task_comment` in `crates/domain/src/tasks.rs`). Denied: `CLAIM`, `WRITE` on ordinary delivery tasks, `APPROVE`, `SECRETS_MANAGE`, `APPEND`, and `SUGGEST`.
- **Distinct network and host perspective and repository allowlist (B6)**: Runs on a strictly isolated host and network perspective: a dedicated release runner host, an isolated LocalVM (`crates/plugin-sandbox-localvm`), or an egress-fenced Kubernetes or devcontainer namespace. It never shares a filesystem, keychain, or network namespace with Builder, Review-Fix, or Integrator slots. Outbound egress allows only:
  1. Official repository `epiphytic/tixology` (`PRODUCTION_REPOSITORY_ID = 1_481_722_192`). **Current code limitation (B6):** `assert_publication_target` (`crates/ci-ops/src/release_publish.rs:294-309`) only blocks `epiphytic/tixology` when `mode != "production"`; in `"production"` mode it accepts **any** syntactically valid repository name and positive `repository_id`. Adding a **positive official-repository allowlist** check in `production` mode is an explicit **`AAF-04`** deliverable.
  2. GitHub Releases and Actions APIs through same-origin, cycle-checked `Link` pagination (zero cross-origin Bearer token forwarding).
  3. Tix verification endpoints.
- **Release-path Python retirement disclosure (B7)**: Today `bundle_plugin` runs `python3` on `.github/scripts/bundle_codex_release.py`, and release statement export/verification runs `python3` on `.devcontainer/tix-ci/release/statement.py` (`crates/ci-ops/src/release_publish.rs`). Neither script is tracked by `pcr-04` or `pcr-05`. Replacing both scripts with native Rust implementations and removing them from the release path is an explicit **`AAF-04`** deliverable.
- **Release-notes PR queue path, separation, and production deployment boundary (F3, S4b, S4c)**:
  - Because the Release Agent lacks `CLAIM`, it does **not** call `release_for_detached_review`. Instead, it opens the `releases/vX.Y.Z.md` PR on its release branch and emits a `Check::PrReview` (`pr_review`) review request (`RCP-13`). The **Independent Reviewer (`secret://roles/reviewer`)** reviews the PR and signs the `pr_review` receipt; the Orchestrator creates/dispatches a release-notes integration item referencing that accepted PR head SHA; and the **Detached-Review Integrator (`AAF-03`, `secret://roles/detached-integrator`)** executes the `--match-head-commit` merge. The Release Agent never reviews or merges its own PR.
  - **Production deployment** (e.g., deploying Cloudflare Workers or live native services outside GitHub Release publication) remains an **explicit operator-authorized action** (controlling session / human gate) and is not owned by the Release Agent in `autonomous-agent-fleet-v2`.
- **Locking and attestation gate**: Acquires a non-blocking exclusive directory lock (`flock_dir_exclusive_nonblocking`) and requires a merged `phase-release` PR plus verified 4-target build attestations (`TARGETS`, `BUILD_ASSETS`, `STATEMENT_ASSET`).
- **Queue and handoff contract**: Activates only at verified phase-close or release-notes boundaries. Runs `crates/ci-ops/src/release_prepare.rs` (`prepare_release_with_clock`, `validate_preview_offline`, `admit_preview_with_clock`, `supersede_preview_with_clock`) and `crates/ci-ops/src/release_publish.rs` (`build_target`, `bundle_plugin`, `inventory_assets`, `verify_tix_evidence`). Verifies post-publication adoption and records signed release evidence on the release tracking ticket. It never writes application code.

### 3.6 Fleet Orchestrator Daemon and Fallback Controller (`AAF-05`) (`role: fleet-orchestrator`) — *Planned (`AAF-05`)*

- **Signer boundary**: Uses dedicated supervisor BIP-340 key `secret://roles/fleet-orchestrator`, which owns `DurableAuthority` and `CheckpointAnchor` in `crates/agent-pool/src/lib.rs`, `Supervisor` custody in `crates/agent-supervisor/src/lib.rs`, and (after the **`AAF-05`** dual-key split) the CI review `issuer_secret_hex` custody separated from Independent Reviewer's `listener_secret_hex`.
- **Least-privilege grants (R3 + F4 + Nit)**:
  - `READ` across active phases and queues (delegable on `/task/`, `/spec/repository/`, and `/history/repository/` so provisioning calls pass `delegable_parent` at `crates/domain/src/provision.rs:402` for enrollment `read` + `claim` at `crates/domain/src/provision.rs:131-132`).
  - `WRITE` on `/task/` strictly by policy for supervisor audit comments (`record_task_comment`, `crates/domain/src/tasks.rs`) and policy-gated `require_reassignment` (`crates/domain/src/tasks.rs`).
  - Bounded **delegable `CLAIM`** (explicitly disclosed; `delegate_grant` in `crates/domain/src/authority.rs:633` enforces that no child grant can exceed its parent's actions, while `delegable_parent` locates the eligible parent) strictly to issue ephemeral or pooled slot enrollment grants within configured phase limits.
  - **Policy-enforced vs server-enforced limits (F4)**: Because `WRITE` on `/task/` technically permits both `close_detached_review` (when the Orchestrator is neither `owner` nor `reviewer`) and ordinary proposal approval (`crates/domain/src/proposals.rs:706`), refraining from closeouts and proposal approvals is a **policy boundary**, not a server denial. By contrast, detached-review `APPROVE` (`approve_detached_recovery`, `decide_detached_review`) and GitHub merges remain **server/credential-enforced** (denied `APPROVE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`, and merge/release tokens).
- **Managed authority**: `Observe`, `Lifecycle`, `Configure`, `Provision`, and `Delegate` on `urn:tixology:managed:resource/...`.
- **Network and host perspective**: Runs as the unified long-lived daemon `tix-agentd` (`crates/agentd/src/daemon.rs`, `crates/agentd/src/manager.rs` with `org.epiphytic.tix-agentd` on launchd and `tix-agentd.service` on systemd, guarded by `crates/agentd/src/recovery_guard.rs`). Manages local worktrees, sandboxes (`devcontainer`, `localvm`, `kubernetes`), and cloud capacity (`gcp`, `cloudflare`).
- **Queue, handoff, exact-ID routing, and fallback semantics (F2)**: Performs deterministic slot admission (`crates/pool-ops/src/builder_roster.rs`, `crates/pool-ops/src/slot2_qualification.rs`), held-alias verification (`crates/pool-ops/src/held_alias_policy.rs`), lease and heartbeat supervision (`crates/pool-ops/src/supervision.rs`, `BACKOFF_SECS`, `run_cycle`, `kick_due`), and crash recovery (`crates/agentd/src/recovery.rs`). Dispatches **by exact ticket ID** using the readable `state` field (with an optional server-side queue filter as an **`AAF-05`** enhancement):
  - `ready` (fresh) and `requeued` from `resume` (no `builder_feedback`) -> **Builder** slot.
  - `requeued` with `builder_feedback` -> **Review-Fix (`AAF-02`)**.
  - On worker crash, lease loss, stall, or external outage: (1) quarantine the affected slot with `recovery_guard`, (2) re-dispatch to a fresh replacement slot or configured fallback preset under `[agents.presets.*]`, (3) reconcile uncertain writes against signed server receipts before retrying, and (4) park in `held` and trigger Agent Doctor or controlling-session escalation only after bounded recovery attempts are exhausted.

### 3.7 Agent Doctor Backstop (`AAF-06`) (`role: agent-doctor`) — *Planned (`AAF-06`)*

- **Signer boundary**: Uses dedicated read-mostly BIP-340 key `secret://roles/agent-doctor`, disjoint from all delivery and orchestration signers. It has zero mutation authority over code, PRs, reviews, closeouts, slot custody, or releases.
- **Least-privilege grants**: `READ` across all fleet task trees, `/spec/repository/`, and `/history/repository/`, plus **`SUGGEST`** on designated diagnostic/investigation task branches so it can propose new investigation tickets with an explicit parent through `capture_finding` -> `require_suggestion` (`crates/domain/src/finding_capture.rs:283-286`) pending independent approval. It does **not** hold `WRITE` or `APPEND` (so it never calls `record_task_comment` or `attach_to` directly on ordinary delivery tickets; when evidence must be attached to an existing ticket, the Fleet Orchestrator or controlling session attaches it). Denied: `CLAIM`, `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, Git write tokens, and cloud write tokens.
- **Managed authority**: `Observe`, `Transcript`, and `Screen` (read-only inspection via `crates/agent-capture`, `crates/agent-journal`, and `crates/agent-status-cli`).
- **Network and host perspective and trigger reality (S1)**:
  - **Shipped today (`hourly_watchdog.rs`)**: `crates/pool-ops/src/hourly_watchdog.rs` uses `CADENCE_MINUTE = b"2-59/5"` (**every 5 minutes**, not hourly), edits crontab rows that run `/cron-check.py`, and kicks the existing `org.epiphytic.tixology.hourly-build-check` job. It does **not** run an Agent Doctor today.
  - **Planned (`AAF-06`)**: Wire two dedicated Agent Doctor triggers:
    1. **Periodic cadence**: Dedicated launchd/systemd timer invoking `crates/pool-ops/src/supervision.rs` (`assess`, `reconcile`, `run_cycle`) and `crates/pool-ops/src/workflow_reconcile.rs` (`scan`, `open_ledger`) across every required fleet role (Builder, Reviewer, Review-Fix, Integrator, and Release).
    2. **Deterministic-state backstop**: Fires immediately when `task_detached_review.state_since` dwell exceeds SLA, a worker exits without a durable handoff receipt (lost tix), `tix trace recovery-report --run-id` reports repeated failures or uncertain writes, `tix stale` flags an unowned transition, or `tix doctor --json` (`crates/cli/src/doctor.rs`) fails local or service probes.

#### Deterministic classification: `external_failure` vs. `harness_bug`

| Classification | Deterministic trigger criteria | Automated action |
| --- | --- | --- |
| `external_failure` | Transient network outage, upstream LLM/API HTTP 429 or 5xx, expired OIDC/ChatGPT/GitHub token, host disk/RAM/container-daemon unavailability, or remote GitHub outage | Emit structured diagnostic report, advise Fleet Orchestrator to apply `BACKOFF_SECS` or a fallback preset, and alert the operator if persistent. Do not file a false harness-bug ticket. |
| `harness_bug` | Deterministic hook or CLI protocol failure, invalid JSON/schema output across clean retries, `path-policy-v1` false denial on an authorized file, lost tix with zero durable receipt after clean worker exit, `crates/ci-ops/src/review.rs` `--version` banner or model-match failure on a supported harness version, replay idempotency violation, Lean ontology drift failure, or repeated deterministic crash with an identical `errorSignature` | Redact all secrets and lease tokens. Deduplicate with `tix duplicates` against open investigations. Submit a `SUGGEST` investigation proposal containing affected tix ID, workflow version, `TIXOLOGY_RECOVERY_RUN_ID`, claim generation, signed receipt IDs, worker exit record, and `errorSignature`. |

## 4. Complete Rust crate reuse map (`rust-cli-platform-v2` to `autonomous-agent-fleet-v2`)

The table below accounts for **all 52 workspace crates** under `crates/*/Cargo.toml` plus the root `tixology` crate.

| Crate | Layer | Verified key symbols and modules | Decision | Target roles and wave |
| --- | --- | --- | --- | --- |
| `tixology` (root `Cargo.toml`) | Layer 1 | `Isolation` (`src/execution_capabilities/environment.rs`, re-exported by `crates/agent-environment`) | Reuse as-is | All roles (`AAF-01`..`AAF-07`) |
| `crates/config-core` | Layer 1 | `CentralConfig`, `AgentProfile`, `ModelArgPreset`, `ListenersConfig`, `ReviewListenerConfig`, `CiListenerConfig`, `PoolConfig`, `resolve_central_config`, `validate_central_config`, `admit_local_placement` (`crates/config-core/src/model.rs`, `crates/config-core/src/lib.rs`) | Extend | Role profiles, egress/network configs, fallback presets (`AAF-02`..`AAF-06`) |
| `crates/plugin-sdk` | Layer 1 | `TixPlugin`, `HarnessPlugin`, `CloudPlugin`, `SandboxPlugin`, `BridgePlugin`, `PluginRegistry`, `StartupPolicy`, `PermissionCeiling`, `SecretScopeAllowlist`, `ProviderEvidence`, `run_harness_conformance` (`crates/plugin-sdk/src/traits.rs`, `crates/plugin-sdk/src/lib.rs`) | Extend | Uniform role plugins and strict permission ceilings (`AAF-02`..`AAF-06`) |
| `crates/turn-policy` | Layer 1 | `WorkflowRole`, `RoleGuidanceInput`, `evaluate_handoff_policy`, `evaluate_tool_check`, `verify_envelope` (`crates/turn-policy/src/lib.rs`) | Extend | Per-role path policies and guidance envelopes (`AAF-02`..`AAF-06`) |
| `crates/identity` | Layer 1 | `NostrSigner`, `verify`, `SecretBinding`, `SecretFrame`, `SecretRecipient`, `Permission`, `Scope`, `Grant`, `SignedGrant`, `Request`, `SignedRequest`, `ReviewRecord`, `ReviewFinding`, `ReviewInvocationMetadata`, `sign_review_record_deterministic`, `verify_review_record` (`crates/identity/src/lib.rs`, `crates/identity/src/managed_authority.rs`, `crates/identity/src/evidence/checks.rs`) | Extend | Disjoint BIP-340 signers, scoped token frames, review attestations (`AAF-02`..`AAF-04`) |
| `crates/ontology` | Layer 1 | `phase_graph_json` (`crates/ontology/src/navigation.rs`) | Reuse as-is | Controlling Session, Review-Fix, Agent Doctor (`AAF-02`, `AAF-06`) |
| `crates/code-search` | Layer 1 | `search_workspace_detailed`, `record_dirty_paths`, `tokenize`, `telemetry`, `improver` (`crates/code-search/src/lib.rs`) | Reuse as-is | Builder, Independent Reviewer, Review-Fix (`AAF-02`, `AAF-07`) |
| `crates/workflow` | Layer 1 | `Package`, `Facts`, `Guard`, `Evidence`, `AdapterOperation`, `BoundaryFixture`, `SelectionState`, `SelectionEvent` (`crates/workflow/src/lib.rs`) | Extend | Multi-role fleet transition guards and boundary fixtures (`AAF-07`) |
| `crates/domain` | Portable core | `READ`, `WRITE`, `CLAIM`, `APPEND`, `SUGGEST`, `APPROVE`, `SECRETS_MANAGE`, `read_detached_review`, `detached_review_queue`, `release_for_detached_review`, `decide_detached_review`, `resume_detached_review`, `close_detached_review`, `reap_detached_reviews`, `approve_detached_recovery`, `save_retained_supersession`, `record_task_comment`, `require_reassignment`, `delegate_grant`, `delegable_parent`, `review_proposal`, `dashboard_access`, `finding_capture`, `workflow_role_preview`, `pools`, `secrets`, `managed_stream` (`crates/domain/src/authority.rs`, `crates/domain/src/task_detached_review.rs`, `crates/domain/src/task_detached_review/disposition.rs`, `crates/domain/src/tasks.rs`, `crates/domain/src/finding_capture.rs`, `crates/domain/src/imports/stage.rs`, `crates/domain/src/proposals.rs`, `crates/domain/src/provision.rs`) | Extend | Server-enforced signer separation, detached queue, `invalidate_acceptance_and_requeue` (`AAF-03`), finding capture (`AAF-02`, `AAF-03`, `AAF-06`) |
| `crates/ticket-archive` | Portable core | `ArchiveRecord`, `ArchiveKeys`, `ci_log`, `objects`, `r2` (`crates/ticket-archive/src/lib.rs`) | Reuse as-is | All server-backed roles (`AAF-07`) |
| `crates/turn-runtime` | Layer 2 | `agent_launch`, `assignment`, `binding`, `dispatch`, `intake`, `ledger`, `path_policy_hook`, `pool_rollout`, `trace_hook`, `turn_update` (`crates/turn-runtime/src/lib.rs`) | Extend | Role-scoped hook runtime, launch supervision, trace capture (`AAF-02`..`AAF-06`) |
| `crates/ci-ops` | Layer 2 | `tick`, `DriverHost`, `Archive`, `HostContext`, `RunOutcome`, `PluginReviewDriverHost`, `CiServerClient`, `resolve_review_listener_config`, `verify_git_workspace`, `parse_and_validate_review_output`, `LocalProcessReviewRunner`, `prepare_release_with_clock`, `validate_preview_offline`, `admit_preview_with_clock`, `supersede_preview_with_clock`, `assert_publication_target`, `PRODUCTION_REPOSITORY_ID`, `build_target`, `bundle_plugin`, `sign_tag_payload`, `verify_tag_signature`, `verify_tix_evidence`, `GithubEventsBridge`, `BeadsSyncBridge`, `QueueWatcherBridge` (`crates/ci-ops/src/lib.rs`, `crates/ci-ops/src/driver.rs`, `crates/ci-ops/src/review.rs`, `crates/ci-ops/src/release_prepare.rs`, `crates/ci-ops/src/release_publish.rs`) | Extend | Independent Reviewer (`RCP-13` `Check::PrReview`), `AAF-03` detached adapter + disposable checkout, `AAF-04` positive allowlist + Rust release helpers, `AAF-05` key custody split (`AAF-03`..`AAF-05`) |
| `crates/ontology-ops` | Layer 2 | `coordinate`, `preview`, `reconstruct`, `canonical_graph_bytes`, `SyncSession`, `compute_source_manifest`, `read_staged`, `transport` (`crates/ontology-ops/src/lib.rs`, `crates/ontology-ops/src/batch.rs`, `crates/ontology-ops/src/merge_preview.rs`, `crates/ontology-ops/src/publish.rs`, `crates/ontology-ops/src/sync.rs`) | Extend | Review-Fix merge previews and Integrator live signed Rust batch publisher (`AAF-02`, `AAF-03`) |
| `crates/pool-ops` | Layer 2 | `builder_roster`, `held_alias_policy`, `scheduler_guard`, `Slot2Guardian`, `LiveNativePoolGuardian`, `qualify_fence`, `assess`, `classify`, `reconcile`, `run_cycle`, `kick_due`, `BACKOFF_SECS`, `CADENCE_MINUTE`, `LAUNCHD_LABEL`, `cron_check`, `scan`, `open_ledger`, `custody_setup`, `historical_activity_review`, `migration`, `retrospective_review`, `review_artifact`, `rollout_and_custody` (`crates/pool-ops/src/lib.rs`, `crates/pool-ops/src/supervision.rs`, `crates/pool-ops/src/hourly_watchdog.rs`, `crates/pool-ops/src/workflow_reconcile.rs`) | Extend | Fleet Orchestrator supervision and Agent Doctor periodic/backstop triggers (`AAF-05`, `AAF-06`) |
| `crates/agentd` | Layer 2 | `daemon`, `daemon_cli`, `lifecycle`, `manager`, `ci_listener`, `ci_review`, `recovery`, `recovery_guard` (`crates/agentd/src/lib.rs`, `crates/agentd/src/daemon.rs`, `crates/agentd/src/manager.rs`, `crates/agentd/src/recovery_guard.rs`) | Extend | Unified Fleet Orchestrator host daemon replacing ad-hoc slot launcher glue (`AAF-05`) |
| `crates/agent-supervisor` | Layer 2 | `Supervisor`, `Broker`, `Dispatch`, `Receipt`, `CommandState` (`crates/agent-supervisor/src/lib.rs`) | Reuse as-is | Fleet Orchestrator durable command custody (`AAF-05`) |
| `crates/agent-supervisor-broker` | Layer 2 | `CommandBroker` (`crates/agent-supervisor-broker/src/lib.rs`) | Reuse as-is | Supervisor broker command execution bridge (`AAF-05`) |
| `crates/agent-pool` | Layer 2 | `Pool`, `Policy`, `DurableAuthority`, `Anchor`, `Binding`, `ClaimPin`, `SignedProof` (`crates/agent-pool/src/lib.rs`) | Extend | Multi-role slot pool admission and anchor fencing (`AAF-05`) |
| `crates/agent-host` | Layer 2 | `Registry`, `Host`, `Checkpoint`, `CheckpointAnchor`, `placement` (`crates/agent-host/src/lib.rs`) | Reuse as-is | Host registration and capacity checkpoints (`AAF-05`) |
| `crates/agent-router` | Layer 2 | `Router`, `RoutingContext` (`crates/agent-router/src/lib.rs`) | Reuse as-is | Policy-pinned local inbox for verified task streams (`AAF-05`) |
| `crates/agent-adapters` | Layer 2 | `Queue`, `Inbox`, `SignedBrief`, `Retirement` (`crates/agent-adapters/src/lib.rs`) | Reuse as-is | Worker adapter brief delivery and retirement (`AAF-05`) |
| `crates/agent-session` | Layer 2 | `ManagedSession`, `TixAuthority`, `ClaimBinding` (`crates/agent-session/src/lib.rs`) | Reuse as-is | Scoped signing session custody per role (`AAF-05`) |
| `crates/agent-environment` | Layer 2 | `WorkspacePool`, `AssignmentWorkspace` (`crates/agent-environment/src/lib.rs`; re-exports `Isolation` from root `tixology`) | Reuse as-is | Isolated per-assignment worktree provisioning (`AAF-02`, `AAF-05`) |
| `crates/agent-capture` | Layer 2 | `CaptureJournal`, `EventKind`, `RetentionGap` (`crates/agent-capture/src/lib.rs`) | Reuse as-is | Agent Doctor read-only transcript/screen capture (`AAF-06`) |
| `crates/agent-journal` | Layer 2 | `inspection`, `ops`, `store` (`crates/agent-journal/src/lib.rs`) | Reuse as-is | Agent Doctor audit journal inspection (`AAF-06`) |
| `crates/agent-rollout` | Layer 2 | `Rollout`, `Attempt`, `Phase`, `Status` (`crates/agent-rollout/src/lib.rs`) | Reuse as-is | Controlled worker binary rollout (`AAF-05`) |
| `crates/agent-upgrade` | Layer 2 | `RECOVERY_FORMAT` (`crates/agent-upgrade/src/lib.rs`) | Reuse as-is | `tix-agentd` safe upgrades (`AAF-05`) |
| `crates/agent-services` | Layer 2 | `Executor`, `Registry`, `Callback`, `ActionKind` (`crates/agent-services/src/lib.rs`) | Reuse as-is | Managed-service callback execution (`AAF-05`) |
| `crates/agent-transport` | Layer 2 | `Session`, `Launch`, `Observer`, `ProcessIdentity` (`crates/agent-transport/src/lib.rs`) | Reuse as-is | Worker process transport and boot-scope tracking (`AAF-05`, `AAF-06`) |
| `crates/agent-provider` | Layer 2 | `Ledger`, `Adapter` (`crates/agent-provider/src/lib.rs`; re-exports `Grant`, `Permission` from `crates/identity`) | Reuse as-is | Provisioning authority ledger beneath cloud/sandbox plugins (`AAF-04`, `AAF-05`) |
| `crates/agent-cloud` | Layer 2 | `Definition`, `budget`, `gcp`, `simulator` (`crates/agent-cloud/src/lib.rs`) | Reuse as-is | Cloud instance budget and lifecycle substrate (`AAF-05`) |
| `crates/agent-localvm` | Layer 2 | `LocalVm`, `Lima`, `WarmIsolation` (`crates/agent-localvm/src/lib.rs`) | Reuse as-is | Ephemeral VM substrate for Isolated Release Agent and builders (`AAF-04`, `AAF-05`) |
| `crates/agent-kubernetes` | Layer 2 | `Kubernetes` (`crates/agent-kubernetes/src/lib.rs`) | Reuse as-is | Kubernetes pod substrate for remote sandboxes (`AAF-04`, `AAF-05`) |
| `crates/agent-terraform` | Layer 2 | `Terraform`, `matches_reviewed_plan` (`crates/agent-terraform/src/lib.rs`) | Reuse as-is | Reviewed Terraform plan gate (`AAF-04`) |
| `crates/agent-bootstrap` | Layer 2 | `Pins`, `Challenge`, `SignedReadiness`, `issue`, `answer` (`crates/agent-bootstrap/src/lib.rs`) | Reuse as-is | Initial host enrollment (`AAF-05`) |
| `crates/agent-cache` | Layer 2 | `Cache` (`crates/agent-cache/src/lib.rs`) | Reuse as-is | Builder and CI slot cache reuse (`AAF-05`) |
| `crates/agent-exec` | Layer 2 | `ledger`, `podman`, `policy`, `process`, `supervisor` (`crates/agent-exec/src/main.rs`) | Reuse as-is | Container execution ledger (`AAF-04`, `AAF-05`) |
| `crates/agent-terminal` | Layer 2 | `direct`, `process`, `screen`, `tmux` (`crates/agent-terminal/src/lib.rs`) | Reuse as-is | Local terminal attachment substrate (`AAF-05`) |
| `crates/agent-command-cli` | Layer 2 | `main` (`crates/agent-command-cli/src/main.rs`) | Reuse as-is | Managed-service operator bridge (`AAF-05`) |
| `crates/agent-router-cli` | Layer 2 | `main` (`crates/agent-router-cli/src/main.rs`) | Reuse as-is | Managed stream routing inspection (`AAF-05`) |
| `crates/agent-screen-cli` | Layer 2 | `main` (`crates/agent-screen-cli/src/main.rs`) | Reuse as-is | Agent Doctor read-only screen observation (`AAF-06`) |
| `crates/agent-status-cli` | Layer 2 | `main` (`crates/agent-status-cli/src/main.rs`) | Reuse as-is | Agent Doctor status observation (`AAF-06`) |
| `crates/plugin-harness` | Layer 3 | `HarnessAdapter`, `HarnessKind`, `CodexReleasesPolicy`, `select_codex_launch`, `dispatch_harness_hook`, `verify_claude_auth_status`, `verify_agy_readiness_probe`, `OpenCodeSession` (`crates/plugin-harness/src/lib.rs`) | Extend | Harness readiness probes and Doctor diagnostics (`AAF-06`) |
| `crates/plugin-cloud-gcp` | Layer 3 | `manifest`, `plugin_schema`, `register_plugin` (`crates/plugin-cloud-gcp/src/lib.rs`) | Reuse as-is | Cloud placement without `pcr-04` Python wrappers (`AAF-05`) |
| `crates/plugin-cloud-cloudflare` | Layer 3 | `manifest`, `plugin_schema`, `register_plugin` (`crates/plugin-cloud-cloudflare/src/lib.rs`) | Reuse as-is | Cloudflare runtime integration without `pcr-04` Python wrappers (`AAF-04`, `AAF-05`) |
| `crates/plugin-sandbox-devcontainer` | Layer 3 | `DevcontainerPlugin` (`crates/plugin-sandbox-devcontainer/src/adapter.rs`) | Extend | Egress-fenced container profiles for Isolated Release Agent (`AAF-04`) |
| `crates/plugin-sandbox-localvm` | Layer 3 | `LocalVmPlugin` (`crates/plugin-sandbox-localvm/src/adapter.rs`) | Extend | Isolated VM release profile and cleanup (`AAF-04`) |
| `crates/plugin-sandbox-kubernetes` | Layer 3 | `KubernetesPlugin` (`crates/plugin-sandbox-kubernetes/src/adapter.rs`) | Extend | NetworkPolicy-fenced release namespace profile (`AAF-04`) |
| `crates/cli` | Layer 4 | `ci_ops_cmd`, `ci_sign`, `pool_cmd`, `ontology_cmd`, `turn_cmd`, `config_cmd`, `plugin_cmd`, `detached_review_cli`, `doctor`, `stale`, `trace_report`, `project_status` (`crates/cli/src/main.rs`, `crates/cli/src/ci_sign.rs`, `crates/cli/src/ci_ops_cmd.rs`, `crates/cli/src/pool_cmd.rs`, `crates/cli/src/ontology_cmd.rs`, `crates/cli/src/detached_review_cli.rs`, `crates/cli/src/doctor.rs`) | Extend | Thin CLI entrypoints for all fleet roles; live signed ontology batch publisher wiring (`AAF-03`, `AAF-02`..`AAF-06`) |
| `crates/dashboard-web` | Layer 4 | `auth`, `status`, `project_status_board`, `project_task_detail` (`crates/dashboard-web/src/lib.rs`) | Extend | Read-only fleet health and Agent Doctor status views within Brotli budgets (`AAF-06`) |
| `crates/worker` | Layer 4 | `fetch` (`crates/worker/src/lib.rs`) | Reuse as-is | Dual-host qualification target (`AAF-07`) |
| `crates/native` | Layer 4 | `main`, `federation`, `relay`, `store` (`crates/native/src/main.rs`) | Reuse as-is | Dual-host qualification target (`AAF-07`) |
| `crates/workflow-lean` | Layer 4 | `DriftSnapshot`, `DriftArgs`, `parse_drift_args`, `ontology_drift`, `qualification`, `model`, `budget`, `ratchet` (`crates/workflow-lean/src/ontology_drift.rs`, `crates/workflow-lean/src/main.rs`) | Extend | Lean 4.36.0 proofs of signer separation, non-self-approval, non-self-closeout (`AAF-07`) |

### Explicit Extend vs. Replace decisions

- **Reuse as-is**: `tixology`, `crates/ontology`, `crates/code-search`, `crates/ticket-archive`, `crates/plugin-cloud-gcp`, `crates/plugin-cloud-cloudflare`, `crates/worker`, `crates/native`, and the supporting `crates/agent-*` substrate (`agent-supervisor`, `agent-supervisor-broker`, `agent-host`, `agent-router`, `agent-adapters`, `agent-session`, `agent-environment`, `agent-capture`, `agent-journal`, `agent-rollout`, `agent-upgrade`, `agent-services`, `agent-transport`, `agent-provider`, `agent-cloud`, `agent-localvm`, `agent-kubernetes`, `agent-terraform`, `agent-bootstrap`, `agent-cache`, `agent-exec`, `agent-terminal`, and the four `agent-*-cli` binaries).
- **Extend**: `crates/config-core`, `crates/plugin-sdk`, `crates/turn-policy`, `crates/identity`, `crates/workflow`, `crates/domain`, `crates/turn-runtime`, `crates/ci-ops` (including the unified `RCP-13` reviewer in `crates/ci-ops/src/review.rs`), `crates/ontology-ops`, `crates/pool-ops`, `crates/agentd`, `crates/agent-pool`, `crates/plugin-harness`, `crates/plugin-sandbox-devcontainer`, `crates/plugin-sandbox-localvm`, `crates/plugin-sandbox-kubernetes`, `crates/cli`, `crates/dashboard-web`, and `crates/workflow-lean`.
- **Replace**: Ad-hoc interactive controlling-session delivery loops, manual per-slot launcher shell glue, legacy cron wrapper scripts, manual hourly status checks, `deploy/cloudflare/ontology_batch.py` (wired into `tix ontology batch tick` and `flush` in **`AAF-03`**), and the two remaining release-path Python helpers (`.github/scripts/bundle_codex_release.py` and `.devcontainer/tix-ci/release/statement.py`, replaced in **`AAF-04`**). This phase does **not** replace any shipped `rust-cli-platform-v2` or `crates/agent-*` Rust crate, does **not** create a duplicate `crates/reviewer` crate, and does **not** depend on Python scripts slated for retirement in `pcr-04` or `pcr-05`.

## 5. End-to-end delivery flow and wave plan (`AAF-01`..`AAF-07`)

```mermaid
sequenceDiagram
    participant CS as Controlling Session
    participant FO as Fleet Orchestrator
    participant B as Builder
    participant R as Independent Reviewer
    participant RF as Review-Fix / PR / Ontology Prep
    participant DI as Detached-Review Integrator
    participant REL as Isolated Release Agent
    participant DOC as Agent Doctor

    CS->>FO: Ingest ticket and policy updates
    FO->>B: Exact-ID dispatch (fresh ready / resumed hold)
    B->>R: Branch pushed, PR open, ontology reconciled, exact SHA submitted
    R->>FO: changes_requested (requeued + builder_feedback)
    FO->>RF: Exact-ID dispatch (requeued + builder_feedback)
    RF->>R: Fixed SHA on open PR with ontology reconciled
    R->>DI: accepted ReviewRecord on exact PR head SHA
    opt Post-accepted rebase/SHA change (AAF-03)
        DI->>FO: invalidate_acceptance_and_requeue (keeps task_open = 1)
    end
    DI->>DI: Verify owner != integrator != reviewer
    DI->>FO: --match-head-commit merge, ontology batch publish (AAF-03), cleanup, closeout receipt
    FO->>REL: Phase-release boundary trigger
    REL->>R: releases/vX.Y.Z.md PR via Check::PrReview (no CLAIM)
    R->>DI: Accepted pr_review receipt on notes PR
    DI->>REL: Merged release-notes PR
    REL->>REL: Isolated build attestations, tag sign, publish (prod deploy remains operator-auth)
    DOC-->>FO: Periodic + deterministic-state backstop checks
    DOC-->>CS: Redacted SUGGEST harness_bug proposals only
```

### Phase wave plan

| Wave | Status | Native Tix ID | Scope |
| --- | --- | --- | --- |
| `AAF-01` | Complete (this PR) | `plan-3bb78f8fc793bdb9af05d08bb6ee30f95dc1f177ede69f4066cb44593ed70b76` | Define autonomous fleet role architecture, cryptographic separation boundaries, controlling-session scope, and 52-crate Rust reuse map |
| `AAF-02` | Planned | `plan-0d08885dd38264cafc15a071e1a283223302ad46ed30d5facfa852781f79a4df` | Build Review-Fix, PR, and Ontology Prep agent (`requeued` `builder_feedback` sole owner, spec-only `SUGGEST` ontology proposals, pre-review PR/ontology prep, no self-approve or self-merge) |
| `AAF-03` | Planned | `plan-a896a564c6239d38446f875943a0c7a4509897a5079e4834ba371cd128dba603` | Build independent Detached-Review Integrator (`accepted` queue `WRITE`, `--match-head-commit` merge, closeout/retire, `releases/vX.Y.Z.md` PR merge), add `invalidate_acceptance_and_requeue` server transition, wire live signed Rust coordinator publisher into `tix ontology batch tick` and `flush` (replacing `deploy/cloudflare/ontology_batch.py`), add `detached-review-v1` acquire/decision adapter for `crates/ci-ops/src/review.rs`, and enforce read-only/disposable reviewer checkouts |
| `AAF-04` | Planned | `plan-537cef1a73f9d3d77a9ef53d9dd8a865a9dc1eacaf89a9545dce1ed4870241c2` | Build Isolated Release Agent with separate network perspective, `Check::PrReview` release-notes PR handoff, positive `PRODUCTION_REPOSITORY` allowlist in `assert_publication_target`, and native Rust replacements removing `.github/scripts/bundle_codex_release.py` and `.devcontainer/tix-ci/release/statement.py` |
| `AAF-05` | Planned | `plan-e54a3b1e131fb615465bff6a6e8744b86e94a0ecdb74a8e9abdddb4396b776e0` | Unify autonomous Fleet Orchestrator daemon, slot lifecycle controller, delegable `READ` + `CLAIM` enrollment grants, exact-ID `requeued` / resumed-hold routing (with optional server filter), scoped Builder PR-create token custody, and split CI review `issuer_secret_hex` custody from `PluginReviewDriverHost` |
| `AAF-06` | Planned | `plan-bfe5fed1d5065bf93fb2d7d2a4e9428698e50aaa15b50ec4c5ae9ebf53536b68` | Build Agent Doctor periodic + deterministic-state trigger wiring (separate from `hourly_watchdog.rs` `/cron-check.py` crontab manager) and redacted `SUGGEST` harness-bug detector |
| `AAF-07` | Planned | `plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0` | Qualify end-to-end autonomous fleet on dual hosts, author role skills, and lock Lean ontology proofs |

## 6. Verification

Run these commands from the repository root:

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test autonomous_agent_fleet_architecture
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
cargo test --locked --manifest-path qa/Cargo.toml --test python_migration_inventory
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml -- verify-ontology-drift --repo . --require-plugin-skills --require-enabled-registered --lean "$HOME/.local/opt/lean-4.36.0/bin/lean"
```

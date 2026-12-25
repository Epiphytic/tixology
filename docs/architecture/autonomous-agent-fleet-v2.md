# Autonomous Agent Fleet Architecture (`autonomous-agent-fleet-v2`)

This document is the ratified architecture for phase `autonomous-agent-fleet-v2` (task `AAF-01`, `plan-3bb78f8fc793bdb9af05d08bb6ee30f95dc1f177ede69f4066cb44593ed70b76`).
It defines each autonomous fleet role, its cryptographic signer boundary, its least-privilege grants, its network and host perspective, its queue and handoff contract, and the complete Rust crate reuse map built on `rust-cli-platform-v2`.

## 1. Purpose, baseline, and platform invariants

This design builds directly on commit `307e6aa36bbf76106de3bc593b5e3f1617f05d7a` (`origin/main`).
PR #806 (`pcr-03`, merged `2026-12-25T13:18:01Z`) and PRs #801 through #806 are merged.
All `RCP-01` through `RCP-13` deliverables from [rust-cli-platform-v2.md](rust-cli-platform-v2.md) are shipped.

Four hard invariants govern `autonomous-agent-fleet-v2`:

1. **Zero routine controlling-session involvement**: Normal delivery runs end-to-end across specialized autonomous Rust agents and the Fleet Orchestrator.
2. **Strict cryptographic signer separation**: Each autonomous role uses a distinct BIP-340 Nostr signer identity (`crates/identity/src/lib.rs`, `NostrSigner`) with least-privilege Tix project grants (`crates/domain/src/authority.rs`) and managed-authority permissions (`crates/identity/src/managed_authority.rs`).
3. **Rust-native execution only**: Autonomous roles do not depend on Python scripts slated for retirement in `pcr-04` (18 cloud and sandbox CLI wrappers) or `pcr-05` (14 cross-imported CI migration scripts, `convert.py`, and 5 incomplete migration drivers). Every role invokes native Rust crates or `tix` CLI subcommands (`tix ci ops`, `tix pool`, `tix ontology`, `tix turn`, `tix review`, `tix doctor`, `tix config`, and `tix plugin`).
4. **Unified RCP-13 reviewer location**: The `RCP-13` ticket (PR #799) did not create a separate `crates/reviewer` crate. Instead, it unified ticket review inside Layer 2 `crates/ci-ops/src/review.rs` running directly on `crates/ci-ops/src/driver.rs` (`tix ci ops review`, wired in `crates/cli/src/ci_ops_cmd.rs`, with Layer 1 types in `crates/identity/src/evidence/checks.rs`). `autonomous-agent-fleet-v2` extends this existing engine and does not create a duplicate `crates/reviewer` crate.

## 2. Interactive controlling session boundary

The interactive controlling session exists only for governance, ingestion, and policy.
It does not execute routine delivery work.

### Allowed responsibilities

1. Perform ticket/ontology ingestion: create, accept, prioritize, organize, and connect Tix tickets, epics, phases, and dependencies (`tix create`, `tix accept`, `tix priority`, `tix phase`, `tix graph`).
2. Curate repository ontology structure, vocabulary (`docs/ontology/vocabulary.ttl`), and major architectural decisions.
3. Update `AGENTS.md`, `.tixology/config.toml` defaults, workflow package activations, and human-condition or production-release authorization policies.
4. Resolve explicit human-condition gates and high-severity escalations filed by the Agent Doctor or the Fleet Orchestrator.

### Prohibited responsibilities (owned by the autonomous fleet)

- Claiming or implementing delivery tickets (owned by `Builder`).
- Running code or ontology reviews (owned by `Independent Reviewer`).
- Applying review fixes, opening or rebasing PRs, routine per-PR ontology reconciliation, head-conditional merges, post-merge Dev ontology batch ticks, or worktree cleanup (owned by `Review-Fix, PR, Ontology, Merge, and Cleanup Agent`).
- Executing detached-review closeouts, holds or resumes, or retirements (owned by `Detached-Review Integrator`).
- Preparing `releases/vX.Y.Z.md` PRs, validating release attestations, or publishing releases (owned by `Isolated Release Agent`).
- Managing worker slot lifecycles, restarts, heartbeats, or fallback dispatch (owned by `Fleet Orchestrator`).
- Running hourly health sweeps, lease-expiry reconciliations, or filing harness-bug findings (owned by `Agent Doctor`).

```mermaid
flowchart TD
    CS["Controlling Session (ticket/ontology ingestion, AGENTS.md, policies)"]
    FO["Fleet Orchestrator (tix-agentd, secret://roles/fleet-orchestrator)"]
    B["Builder (secret://roles/builder/slot-N)"]
    R["Independent Reviewer (RCP-13 crates/ci-ops/src/review.rs, secret://roles/reviewer)"]
    RF["Review-Fix / PR / Ontology / Merge Agent (secret://roles/review-fixer)"]
    DI["Detached-Review Integrator (secret://roles/detached-integrator)"]
    REL["Isolated Release Agent (secret://roles/release-agent, isolated egress)"]
    DOC["Agent Doctor (secret://roles/agent-doctor, read-only + findings)"]

    CS -->|"ingested tasks and policies"| FO
    FO -->|"leased claim dispatch"| B
    B -->|"detached-review-v1 handoff"| R
    R -->|"changes_requested"| RF
    RF -->|"fresh commit SHA for re-review"| R
    R -->|"accepted ReviewRecord"| RF
    RF -->|"merge_commit evidence"| DI
    DI -->|"closeout receipt"| FO
    FO -->|"phase-release boundary"| REL
    DOC -.->|"hourly + deterministic-state backstop"| FO
    DOC -.->|"read-only audit"| B
    DOC -.->|"read-only audit"| R
    DOC -.->|"read-only audit"| RF
    DOC -.->|"read-only audit"| DI
    DOC -.->|"read-only audit"| REL
    DOC -.->|"escalations and harness_bug findings"| CS
```

## 3. Autonomous fleet roles and cryptographic separation boundaries

Every role operates with an isolated BIP-340 Nostr signing key referenced by `secret://roles/...` and resolved at runtime.
No role shares a signing session or secret key with another role.

### Master role separation matrix

| Role | Signer secret ref and boundary | Tix project grants (`crates/domain/src/authority.rs`) | Managed authority (`crates/identity/src/managed_authority.rs`) | Network and host perspective | Queue and handoff contract |
| --- | --- | --- | --- | --- | --- |
| Builder | `secret://roles/builder/slot-<N>`; disjoint per slot and from all other roles | `READ`, `CLAIM`, `APPEND` on assigned `/task/<phase>/`; `READ` on `/spec/repository/` and `/history/repository/` (no `APPROVE`, `WRITE`, `SECRETS_MANAGE`) | `Observe`, `Message`, `Execute` on `urn:tixology:managed:resource/slot-<N>` | Private worktree or sandbox (`devcontainer`, `localvm`, `kubernetes`, `gcp`); no GitHub write or release egress | Claims via `tix claim-next` / `Binding`; submits exact SHA via `detached-review-v1` (`prepare-review-handoff`) |
| Independent Reviewer (`RCP-13`) | `secret://roles/reviewer` (`[listeners.review].signer_ref`); disjoint from `owner`, fixer, integrator, release, orchestrator, doctor | `READ`, `APPROVE` on `/task/` review branches; `READ` on `/spec/repository/` and `/history/repository/` (no `CLAIM`, `WRITE`, `SECRETS_MANAGE`) | `Observe`, `Execute` on disposable checkout or sandbox container | Clean read-only disposable checkout or sandbox; zero write access to builder worktrees, GitHub remotes, or deploy targets | Consumes `awaiting_review`; runs `tix ci ops review tick`; signs deterministic `ReviewRecord`; commits `accepted` or `changes_requested` |
| Review-Fix, PR, Ontology, Merge, and Cleanup Agent (`AAF-02`) | `secret://roles/review-fixer`; disjoint from Builder, Reviewer, Integrator, Release Agent | `READ`, `CLAIM`, `APPEND`, `SUGGEST` on assigned review-fix/PR tasks; `READ` on `/spec/repository/` and `/history/repository/` (no `APPROVE`, `SECRETS_MANAGE`, closeout) | `Observe`, `Message`, `Execute` on per-PR worktree | Isolated linked worktree; egress limited to Tix dev service and GitHub PR API; short-lived scoped PR token via `SecretFrame` | Consumes `requeued` (fix and resubmit for fresh review) and `accepted` (open PR, merge `--match-head-commit`, ontology batch tick, cleanup) |
| Detached-Review Integrator (`AAF-03`) | `secret://roles/detached-integrator`; server forbids equal `owner` or `reviewer` principal | `READ`, `WRITE` on `/task/` for `closeout`, `resume`, `retire` (no `CLAIM`, `APPROVE`, `SECRETS_MANAGE`) | `Observe` only | Read-only Git mirror (`origin/main` ancestry) and Tix API; zero GitHub write or cloud deploy credentials | Polls `detached_review_queue`; verifies `merge_commit` and independent acceptance; runs `tix review closeout`, `resume`, or `retire` |
| Isolated Release Agent (`AAF-04`) | `secret://roles/release-agent` plus isolated release tag signing key; disjoint from all other roles | `READ` on `/task/`, `/spec/repository/`, `/history/repository/`; `APPEND` on release tracking tickets only (no `CLAIM`, `WRITE`, `APPROVE`) | `Observe`, `Execute` on dedicated release host or fenced VM/namespace | Dedicated release host, isolated LocalVM, or egress-fenced namespace; egress limited to `epiphytic/tixology` and Tix verification endpoints | Runs `release_prepare` and `release_publish` at merged `phase-release` boundaries; verifies 4-target attestations and adoption |
| Fleet Orchestrator (`AAF-05`) | `secret://roles/fleet-orchestrator`; owns `DurableAuthority` and `CheckpointAnchor` | `READ` across active phases; `APPEND` audit comments; bounded `delegable` slot enrollment grants; policy-gated recovery reassignment (no code `APPROVE`) | `Observe`, `Lifecycle`, `Configure`, `Provision`, `Delegate` | Long-lived host daemon `tix-agentd` managing local worktrees, sandboxes, and cloud capacity | Runs slot admission, lease supervision, crash recovery, bounded fallback dispatch, and `held` escalation |
| Agent Doctor (`AAF-06`) | `secret://roles/agent-doctor`; read-mostly diagnostic identity disjoint from all delivery signers | `READ` across fleet trees and ontologies; `APPEND` and finding creation restricted to diagnostic/investigation branches (no `CLAIM`, `APPROVE`, `WRITE`, `SECRETS_MANAGE`) | `Observe`, `Transcript`, `Screen` (read-only inspection) | Independent read-only observer host with no Git write, PR merge, slot custody, or cloud deploy credentials | Runs hourly cadence plus deterministic-state backstop; classifies `external_failure` vs `harness_bug`; self-files redacted investigations |

### 3.1 Builder (`role: builder`)

- **Signer boundary**: Each slot uses a dedicated BIP-340 key (`secret://roles/builder/slot-<N>`). One private signing session binds to one enrolled worktree. A slot never reuses another slot's key.
- **Least-privilege grants**: `READ`, `CLAIM`, and `APPEND` on its assigned `/task/<phase>/` branch, plus `READ` on `/spec/repository/` and `/history/repository/`. It cannot invoke `APPROVE`, detached `WRITE` closeout, `SECRETS_MANAGE`, GitHub merges, or release publication.
- **Managed authority**: `Observe`, `Message`, and `Execute` scoped to `urn:tixology:managed:resource/slot-<N>`.
- **Network and host perspective**: Runs inside an isolated private worktree or configured sandbox (`DevcontainerPlugin`, `LocalVmPlugin`, `KubernetesPlugin`, or `gcp`) admitted by `admit_local_placement` in `crates/config-core/src/placement.rs`. It has no GitHub write credentials and no production deploy egress.
- **Queue and handoff contract**: Acquires a lease via `crates/agent-pool/src/lib.rs` (`Binding`, `ClaimPin`) and `tix claim-next`. Enforces `path-policy-v1` via `crates/turn-policy/src/path_policy.rs` and `crates/turn-runtime/src/dispatch.rs`. Submits the exact tested commit SHA and verification evidence via `detached-review-v1` (`crates/domain/src/task_detached_review.rs`, `release_for_detached_review`, and `prepare-review-handoff`), then exits cleanly. It re-enters only when a ticket moves to `requeued` with `builder_feedback`.

### 3.2 Independent Reviewer (`RCP-13`, `crates/ci-ops/src/review.rs`) (`role: reviewer`)

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/reviewer` configured in `.tixology/config.toml` under `[listeners.review].signer_ref`. The server enforces `reviewer != owner` in `crates/domain/src/task_detached_review.rs` and `Guard::IndependentReviewer` in `crates/workflow/src/lib.rs`.
- **Least-privilege grants**: `READ` and `APPROVE` on `/task/` review branches (covering `acquire`, `decision`, `recovery-approval`, and `retire-authorize`), plus `READ` on `/spec/repository/` and `/history/repository/`. It cannot hold `CLAIM`, `WRITE`, `SECRETS_MANAGE`, or Git push and merge tokens.
- **Managed authority**: `Observe` and `Execute` scoped to the disposable checkout or sandbox container.
- **Network and host perspective**: Executes in a clean read-only disposable checkout validated by `verify_git_workspace` in `crates/ci-ops/src/review.rs` or in an isolated sandbox using `SandboxPlugin::teardown_by_id` for restart-safe cleanup. Runs `tix ci ops review tick` on `crates/ci-ops/src/driver.rs` (`tick`) through `PluginReviewDriverHost`. It has zero write access to builder worktrees, GitHub remotes, or cloud deploy targets.
- **Queue and handoff contract**: Consumes `awaiting_review` items from `detached_review_queue` or `Check::PrReview`. Injects the configured Layer 3 `HarnessPlugin` (`claude`, `agy`, `codex`, or `opencode`). Validates structured output via `parse_and_validate_review_output`, `model_matches_pinned`, and `parse_cli_version`. Signs a deterministic BIP-340 DSSE `ReviewRecord` via `sign_review_record_deterministic` and `verify_review_record` in `crates/identity/src/evidence/checks.rs`, then commits `accepted` or `changes_requested` via `decide_detached_review`.

### 3.3 Review-Fix, PR, Ontology, Merge, and Cleanup Agent (`AAF-02`) (`role: review-fixer-pr-merge`)

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/review-fixer`. Any commit created by this agent **must** receive a fresh Independent Reviewer `ReviewRecord` on the exact new head SHA before merge. This agent holds zero `APPROVE` authority and cannot self-approve its own fixes.
- **Least-privilege grants**: `READ`, `CLAIM`, `APPEND`, and `SUGGEST` on assigned review-fix and PR tasks, plus `READ` on `/spec/repository/` and `/history/repository/`. It cannot invoke `APPROVE`, `SECRETS_MANAGE`, detached `closeout`, or release tag signing.
- **Scoped GitHub and ontology permissions**: Receives a short-lived, PR-scoped GitHub token via `SecretBinding`, `SecretFrame`, and `SecretRecipient` in `crates/identity/src/lib.rs`. The token allows only feature-branch push, PR creation or update, and head-conditional merge (`--match-head-commit`) after independent `ReviewRecord` approval and required checks pass. Runs native `crates/ontology-ops` commands (`tix ontology merge-preview`, `tix ontology digest`, `tix ontology batch tick`) and executes `git worktree remove` cleanup.
- **Network and host perspective**: Runs in an isolated per-PR linked worktree. Outbound egress allows only the Tix dev service and the GitHub PR API. It has zero access to release signing keys, Cloudflare production deploy credentials, or Apple notarization keys.
- **Queue and handoff contract**: Serves two deterministic paths:
  1. On `requeued` (`changes_requested`) with `builder_feedback`: applies fixes, reconciles `docs/ontology/specification/` and `docs/ontology/history/`, reruns affected tests plus `repository_ontology` and strict `workflow-lean verify-ontology-drift`, and resubmits the new commit SHA to the Independent Reviewer.
  2. On `accepted`: opens or updates the PR, waits for required checks, executes a head-conditional merge, runs post-merge Dev ontology batch publication via `coordinate` in `crates/ontology-ops/src/batch.rs`, removes temporary worktrees, and emits the exact `merge_commit` evidence for the Detached-Review Integrator.

### 3.4 Detached-Review Integrator Agent (`AAF-03`) (`role: detached-integrator`)

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/detached-integrator`, which must differ from both `owner` and `reviewer`. Server-side enforcement in `crates/domain/src/task_detached_review.rs` (`close_detached_review`) rejects matching principals with HTTP 403 (`row["owner"] == self.req.principal || row["reviewer"] == self.req.principal`). Workflow packages enforce the same rule with `Guard::IndependentIntegrator` in `crates/workflow/src/lib.rs`.
- **Least-privilege grants**: `READ` and `WRITE` on `/task/` (the exact permissions required for `closeout`, `resume`, and `retire`). Denied: `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, Git push and merge tokens, and release or cloud credentials.
- **Managed authority**: `Observe` only for read-only verification.
- **Network and host perspective**: Uses a read-only Git mirror to verify `origin/main` ancestry and squash-merge containment, plus the Tix API. It has zero write access to GitHub, builder worktrees, or cloud providers.
- **Queue and handoff contract**: Polls `detached_review_queue` for `state='accepted' AND owner<>principal AND reviewer<>principal` and `state='held' AND next_owner=principal`. Confirms signed independent acceptance, base-branch `merge_commit`, released human-condition gates, and zero active work lease. Executes idempotent `tix review closeout`, `tix review resume`, or `tix review retire` (requiring a separate `APPROVE` signer's `retire-authorize`) via `crates/cli/src/detached_review_cli.rs`, then reads back the signed receipt via `tix review inspect --operation-id`.

### 3.5 Isolated Release Agent (`AAF-04`) (`role: release-agent`)

- **Signer boundary**: Uses dedicated BIP-340 key `secret://roles/release-agent` plus an isolated release tag signing key consumed by `sign_tag_payload` and verified by `verify_tag_signature` in `crates/ci-ops/src/release_publish.rs`. Neither key is accessible to any other fleet role.
- **Least-privilege grants**: `READ` on `/task/`, `/spec/repository/`, and `/history/repository/`, plus `APPEND` on release tracking and verification tickets only. Denied: `CLAIM`, `WRITE` on ordinary tasks, and `APPROVE` on code changes.
- **Distinct network and host perspective and permissions**: Runs on a strictly isolated host and network perspective: a dedicated release runner host, an isolated LocalVM (`crates/plugin-sandbox-localvm`), or an egress-fenced Kubernetes or devcontainer namespace. It never shares a filesystem, keychain, or network namespace with Builder or Review-Fix slots. Outbound egress allows only:
  1. Official repository `epiphytic/tixology` (`PRODUCTION_REPOSITORY_ID = 1_481_722_192`, enforced by `assert_publication_target` in `crates/ci-ops/src/release_publish.rs`).
  2. GitHub Releases and Actions APIs through same-origin, cycle-checked `Link` pagination (zero cross-origin Bearer token forwarding).
  3. Tix verification endpoints.
- **Locking and attestation gate**: Acquires a non-blocking exclusive directory lock (`flock_dir_exclusive_nonblocking`) and requires a merged `phase-release` PR plus verified 4-target build attestations (`TARGETS`, `BUILD_ASSETS`, `STATEMENT_ASSET`).
- **Queue and handoff contract**: Activates only at verified phase-close or release-notes boundaries. Runs `crates/ci-ops/src/release_prepare.rs` (`prepare_release_with_clock`, `validate_preview_offline`, `admit_preview_with_clock`, `supersede_preview_with_clock`) and `crates/ci-ops/src/release_publish.rs` (`build_target`, `bundle_plugin`, `inventory_assets`, `verify_tix_evidence`). Verifies post-publication adoption and records signed release evidence on the release tracking ticket. It never writes application code.

### 3.6 Fleet Orchestrator Daemon and Fallback Controller (`AAF-05`) (`role: fleet-orchestrator`)

- **Signer boundary**: Uses dedicated supervisor BIP-340 key `secret://roles/fleet-orchestrator`, which owns `DurableAuthority` and `CheckpointAnchor` in `crates/agent-pool/src/lib.rs` and `Supervisor` custody in `crates/agent-supervisor/src/lib.rs`. It never approves reviews, closes out detached reviews, or signs release tags.
- **Least-privilege grants**: `READ` across active phases and queues, `APPEND` for supervisor audit comments, bounded `delegable` grant issuance for ephemeral or pooled slot enrollment within configured phase limits, and recovery reassignment only under explicit policy (`require_reassignment` or `approve_detached_recovery`). Denied: direct `APPROVE` on dispatched code artifacts and GitHub release credentials.
- **Managed authority**: `Observe`, `Lifecycle`, `Configure`, `Provision`, and `Delegate` on `urn:tixology:managed:resource/...`.
- **Network and host perspective**: Runs as the unified long-lived daemon `tix-agentd` (`crates/agentd/src/daemon.rs`, `crates/agentd/src/manager.rs` with `org.epiphytic.tix-agentd` on launchd and `tix-agentd.service` on systemd, guarded by `crates/agentd/src/recovery_guard.rs`). Manages local worktrees, sandboxes (`devcontainer`, `localvm`, `kubernetes`), and cloud capacity (`gcp`, `cloudflare`).
- **Queue, handoff, and fallback semantics**: Performs deterministic slot admission (`crates/pool-ops/src/builder_roster.rs`, `crates/pool-ops/src/slot2_qualification.rs`), held-alias verification (`crates/pool-ops/src/held_alias_policy.rs`), lease and heartbeat supervision (`crates/pool-ops/src/supervision.rs`, `BACKOFF_SECS`, `run_cycle`, `kick_due`), and crash recovery (`crates/agentd/src/recovery.rs`). When a specialized worker crashes, loses its lease, stalls, or encounters an external outage, the Fleet Orchestrator executes deterministic bounded fallback:
  1. Quarantine the affected slot with `recovery_guard`.
  2. Re-dispatch to a fresh replacement slot or a configured fallback preset under `[agents.presets.*]` in `.tixology/config.toml`.
  3. Reconcile any uncertain writes against signed server receipts before retrying.
  4. Park the ticket in `held` and trigger the Agent Doctor or controlling-session escalation only after bounded recovery attempts are exhausted.

### 3.7 Agent Doctor Backstop (`AAF-06`) (`role: agent-doctor`)

- **Signer boundary**: Uses dedicated read-mostly BIP-340 key `secret://roles/agent-doctor`, disjoint from all delivery and orchestration signers. It has zero mutation authority over code, PRs, reviews, closeouts, slot custody, or releases.
- **Least-privilege grants**: `READ` across all fleet task trees, `/spec/repository/`, and `/history/repository/`, plus `APPEND` and finding creation restricted to diagnostic comments and investigation tickets (`tix add`, backed by `crates/domain/src/finding_capture.rs`) under designated investigation branches. Denied: `CLAIM`, `APPROVE`, `WRITE` on ordinary tasks, `SECRETS_MANAGE`, Git write tokens, and cloud write tokens.
- **Managed authority**: `Observe`, `Transcript`, and `Screen` (read-only inspection via `crates/agent-capture`, `crates/agent-journal`, and `crates/agent-status-cli`).
- **Network and host perspective**: Independent read-only observer triggered by two complementary mechanisms:
  1. **Hourly cadence**: Runs through `crates/pool-ops/src/hourly_watchdog.rs` (`CADENCE_MINUTE`, `LAUNCHD_LABEL`, `cron_check`), `crates/pool-ops/src/supervision.rs` (`assess`, `reconcile`, `run_cycle`), and `crates/pool-ops/src/workflow_reconcile.rs` (`scan`, `open_ledger`). Compares signed server receipts against live worker activity across every required role (Builder, Reviewer, Review-Fix, Integrator, and Release).
  2. **Deterministic-state backstop**: Fires immediately when `task_detached_review.state_since` dwell exceeds SLA, a worker exits without a durable handoff receipt (lost tix), `tix trace recovery-report --run-id` reports repeated failures or uncertain writes, `tix stale` flags an unowned transition, or `tix doctor --json` (`crates/cli/src/doctor.rs`) fails local or service probes.

#### Deterministic classification: `external_failure` vs. `harness_bug`

| Classification | Deterministic trigger criteria | Automated action |
| --- | --- | --- |
| `external_failure` | Transient network outage, upstream LLM/API HTTP 429 or 5xx, expired OIDC/ChatGPT/GitHub token, host disk/RAM/container-daemon unavailability, or remote GitHub outage | Emit structured diagnostic report, advise Fleet Orchestrator to apply `BACKOFF_SECS` or a fallback preset, and alert the operator if persistent. Do not file a false harness-bug ticket. |
| `harness_bug` | Deterministic hook or CLI protocol failure, invalid JSON/schema output across clean retries, `path-policy-v1` false denial on an authorized file, lost tix with zero durable receipt after clean worker exit, `crates/ci-ops/src/review.rs` `--version` banner or model-match failure on a supported harness version, replay idempotency violation, Lean ontology drift failure, or repeated deterministic crash with an identical `errorSignature` | Redact all secrets and lease tokens. Deduplicate with `tix duplicates` against open investigations. Self-file (or append primary evidence to) an investigation ticket containing affected tix ID, workflow version, `TIXOLOGY_RECOVERY_RUN_ID`, claim generation, signed receipt IDs, worker exit record, and `errorSignature`. |

## 4. Complete Rust crate reuse map (`rust-cli-platform-v2` to `autonomous-agent-fleet-v2`)

The table below accounts for every Layer 1, portable server core, Layer 2, Layer 3, and Layer 4 crate from `rust-cli-platform-v2`, including every daemon, supervision, CI/ops, search, and workflow crate.

| Crate | Layer | Verified key symbols and modules | Decision | Target roles and wave |
| --- | --- | --- | --- | --- |
| `tixology` (root `Cargo.toml`) | Layer 1 | Root crate providing `rdf` feature types required by `crates/ontology` navigation | Reuse as-is | All roles (`AAF-01`..`AAF-07`) |
| `crates/config-core` | Layer 1 | `CentralConfig`, `AgentProfile`, `ModelArgPreset`, `ListenersConfig`, `ReviewListenerConfig`, `CiListenerConfig`, `PoolConfig`, `resolve_central_config`, `validate_central_config`, `admit_local_placement` (`crates/config-core/src/model.rs`, `crates/config-core/src/lib.rs`) | Extend | Role profiles, egress/network configs, fallback presets (`AAF-02`..`AAF-06`) |
| `crates/plugin-sdk` | Layer 1 | `TixPlugin`, `HarnessPlugin`, `CloudPlugin`, `SandboxPlugin`, `BridgePlugin`, `PluginRegistry`, `StartupPolicy`, `PermissionCeiling`, `SecretScopeAllowlist`, `ProviderEvidence`, `run_*_conformance` (`crates/plugin-sdk/src/traits.rs`, `crates/plugin-sdk/src/lib.rs`) | Extend | Uniform role plugins and strict permission ceilings (`AAF-02`..`AAF-06`) |
| `crates/turn-policy` | Layer 1 | `WorkflowRole`, `RoleGuidanceInput`, `evaluate_handoff_policy`, `evaluate_tool_check`, `verify_envelope` (`crates/turn-policy/src/lib.rs`) | Extend | Per-role path policies and guidance envelopes (`AAF-02`..`AAF-06`) |
| `crates/identity` | Layer 1 | `NostrSigner`, `verify`, `SecretBinding`, `SecretFrame`, `SecretRecipient`, `Permission`, `Scope`, `Grant`, `SignedGrant`, `Request`, `SignedRequest`, `ReviewRecord`, `ReviewFinding`, `ReviewInvocationMetadata`, `sign_review_record_deterministic`, `verify_review_record` (`crates/identity/src/lib.rs`, `crates/identity/src/managed_authority.rs`, `crates/identity/src/evidence/checks.rs`) | Extend | Disjoint BIP-340 signers, scoped token frames, review attestations (`AAF-02`..`AAF-04`) |
| `crates/ontology` | Layer 1 | RDF navigation and graph projection (`tixology_ontology::navigation::phase_graph_json`) | Reuse as-is | Controlling Session, Review-Fix, Agent Doctor (`AAF-02`, `AAF-06`) |
| `crates/code-search` | Layer 1 | `search_workspace_detailed`, `record_dirty_paths`, `tokenize`, `telemetry`, `improver` (`crates/code-search/src/lib.rs`) | Reuse as-is | Builder, Independent Reviewer, Review-Fix (`AAF-02`, `AAF-07`) |
| `crates/workflow` | Layer 1 | `Package`, `Facts`, `Guard`, `Evidence`, `AdapterOperation`, `BoundaryFixture`, `SelectionState`, `SelectionEvent` (`crates/workflow/src/lib.rs`) | Extend | Multi-role fleet transition guards and boundary fixtures (`AAF-07`) |
| `crates/domain` | Portable core | `READ`, `WRITE`, `CLAIM`, `APPEND`, `SUGGEST`, `APPROVE`, `SECRETS_MANAGE`, `read_detached_review`, `detached_review_queue`, `release_for_detached_review`, `decide_detached_review`, `resume_detached_review`, `close_detached_review`, `reap_detached_reviews`, `dashboard_access`, `finding_capture`, `workflow_role_preview`, `pools`, `secrets`, `managed_stream` (`crates/domain/src/authority.rs`, `crates/domain/src/task_detached_review.rs`) | Extend | Server-enforced signer separation, detached queue, finding capture (`AAF-02`, `AAF-03`, `AAF-06`) |
| `crates/ticket-archive` | Portable core | Compacted ticket archive storage shared by `crates/worker` and `crates/native` | Reuse as-is | All server-backed roles (`AAF-07`) |
| `crates/turn-runtime` | Layer 2 | `agent_launch`, `assignment`, `binding`, `dispatch`, `intake`, `ledger`, `path_policy_hook`, `pool_rollout`, `trace_hook`, `turn_update` (`crates/turn-runtime/src/lib.rs`) | Extend | Role-scoped hook runtime, launch supervision, trace capture (`AAF-02`..`AAF-06`) |
| `crates/ci-ops` | Layer 2 | `tick`, `DriverHost`, `Archive`, `HostContext`, `RunOutcome`, `PluginReviewDriverHost`, `resolve_review_listener_config`, `verify_git_workspace`, `parse_and_validate_review_output`, `LocalProcessReviewRunner`, `prepare_release_with_clock`, `validate_preview_offline`, `admit_preview_with_clock`, `supersede_preview_with_clock`, `assert_publication_target`, `PRODUCTION_REPOSITORY_ID`, `build_target`, `bundle_plugin`, `sign_tag_payload`, `verify_tag_signature`, `verify_tix_evidence`, `GithubEventsBridge`, `BeadsSyncBridge`, `QueueWatcherBridge` (`crates/ci-ops/src/lib.rs`, `crates/ci-ops/src/driver.rs`, `crates/ci-ops/src/review.rs`, `crates/ci-ops/src/release_prepare.rs`, `crates/ci-ops/src/release_publish.rs`) | Extend | Independent Reviewer (`RCP-13`), Review-Fix PR checks, Isolated Release Agent (`AAF-02`, `AAF-04`) |
| `crates/ontology-ops` | Layer 2 | `coordinate`, `preview`, `reconstruct`, `canonical_graph_bytes`, `SyncSession`, `compute_source_manifest`, `read_staged`, `transport` (`crates/ontology-ops/src/lib.rs`, `crates/ontology-ops/src/batch.rs`, `crates/ontology-ops/src/merge_preview.rs`, `crates/ontology-ops/src/publish.rs`, `crates/ontology-ops/src/sync.rs`) | Extend | Review-Fix/PR/Ontology/Merge Agent batch ticks and merge previews (`AAF-02`) |
| `crates/pool-ops` | Layer 2 | `builder_roster`, `held_alias_policy`, `scheduler_guard`, `Slot2Guardian`, `LiveNativePoolGuardian`, `qualify_fence`, `assess`, `classify`, `reconcile`, `run_cycle`, `kick_due`, `BACKOFF_SECS`, `CADENCE_MINUTE`, `LAUNCHD_LABEL`, `cron_check`, `scan`, `open_ledger`, `custody_setup`, `historical_activity_review`, `migration`, `retrospective_review`, `review_artifact`, `rollout_and_custody` (`crates/pool-ops/src/lib.rs`, `crates/pool-ops/src/supervision.rs`, `crates/pool-ops/src/hourly_watchdog.rs`, `crates/pool-ops/src/workflow_reconcile.rs`) | Extend | Fleet Orchestrator supervision and Agent Doctor hourly/backstop checks (`AAF-05`, `AAF-06`) |
| `crates/agentd` | Layer 2 | `daemon`, `daemon_cli`, `lifecycle`, `manager` (`org.epiphytic.tix-agentd`, `tix-agentd.service`), `ci_listener`, `ci_review`, `recovery`, `recovery_guard` (`crates/agentd/src/lib.rs`, `crates/agentd/src/daemon.rs`, `crates/agentd/src/manager.rs`, `crates/agentd/src/recovery_guard.rs`) | Extend | Unified Fleet Orchestrator host daemon replacing ad-hoc slot launcher glue (`AAF-05`) |
| `crates/agent-supervisor` | Layer 2 | `Supervisor`, `Broker`, `Dispatch`, `Receipt`, `CommandState` (`crates/agent-supervisor/src/lib.rs`) | Reuse as-is | Fleet Orchestrator durable command custody (`AAF-05`) |
| `crates/agent-supervisor-broker` | Layer 2 | `CommandBroker` (`crates/agent-supervisor-broker/src/lib.rs`) | Reuse as-is | Supervisor broker command execution bridge (`AAF-05`) |
| `crates/agent-pool` | Layer 2 | `Pool`, `Policy`, `DurableAuthority`, `Anchor`, `Binding`, `ClaimPin`, `SignedProof` (`crates/agent-pool/src/lib.rs`) | Extend | Multi-role slot pool admission and anchor fencing (`AAF-05`) |
| `crates/agent-host` | Layer 2 | `Registry`, `Host`, `Checkpoint`, `CheckpointAnchor`, `placement` (`crates/agent-host/src/lib.rs`) | Reuse as-is | Host registration and capacity checkpoints (`AAF-05`) |
| `crates/agent-router` | Layer 2 | `Router`, `RoutingContext` (`crates/agent-router/src/lib.rs`) | Reuse as-is | Policy-pinned local inbox for verified task streams (`AAF-05`) |
| `crates/agent-adapters` | Layer 2 | `Queue`, `Inbox`, `SignedBrief`, `Retirement` (`crates/agent-adapters/src/lib.rs`) | Reuse as-is | Worker adapter brief delivery and retirement (`AAF-05`) |
| `crates/agent-session` | Layer 2 | `ManagedSession`, `TixAuthority`, `ClaimBinding` (`crates/agent-session/src/lib.rs`) | Reuse as-is | Scoped signing session custody per role (`AAF-05`) |
| `crates/agent-environment` | Layer 2 | `WorkspacePool`, `AssignmentWorkspace`, `Isolation` (`crates/agent-environment/src/lib.rs`) | Reuse as-is | Isolated per-assignment worktree provisioning (`AAF-02`, `AAF-05`) |
| `crates/agent-capture` | Layer 2 | `CaptureJournal`, `EventKind`, `RetentionGap` (`crates/agent-capture/src/lib.rs`) | Reuse as-is | Agent Doctor read-only transcript/screen capture (`AAF-06`) |
| `crates/agent-journal` | Layer 2 | `inspection`, `ops`, `store` (`crates/agent-journal/src/lib.rs`) | Reuse as-is | Agent Doctor audit journal inspection (`AAF-06`) |
| `crates/agent-rollout` | Layer 2 | `Rollout`, `Attempt`, `Phase`, `Status` (`crates/agent-rollout/src/lib.rs`) | Reuse as-is | Controlled worker binary rollout (`AAF-05`) |
| `crates/agent-upgrade` | Layer 2 | `RECOVERY_FORMAT` upgrade recovery checks | Reuse as-is | `tix-agentd` safe upgrades (`AAF-05`) |
| `crates/agent-services` | Layer 2 | `Executor`, `Registry`, `Callback`, `ActionKind` (`crates/agent-services/src/lib.rs`) | Reuse as-is | Managed-service callback execution (`AAF-05`) |
| `crates/agent-transport` | Layer 2 | `Session`, `Launch`, `Observer`, `ProcessIdentity` (`crates/agent-transport/src/lib.rs`) | Reuse as-is | Worker process transport and boot-scope tracking (`AAF-05`, `AAF-06`) |
| `crates/agent-provider` | Layer 2 | `Ledger`, `Adapter`, `Grant`, `Permission` (`crates/agent-provider/src/lib.rs`) | Reuse as-is | Provisioning authority ledger beneath cloud/sandbox plugins (`AAF-04`, `AAF-05`) |
| `crates/agent-cloud` | Layer 2 | `Definition`, `budget`, `gcp`, `simulator` (`crates/agent-cloud/src/lib.rs`) | Reuse as-is | Cloud instance budget and lifecycle substrate (`AAF-05`) |
| `crates/agent-localvm` | Layer 2 | `LocalVm`, `Lima`, `WarmIsolation` (`crates/agent-localvm/src/lib.rs`) | Reuse as-is | Ephemeral VM substrate for Isolated Release Agent and builders (`AAF-04`, `AAF-05`) |
| `crates/agent-kubernetes` | Layer 2 | `Kubernetes` (`crates/agent-kubernetes/src/lib.rs`) | Reuse as-is | Kubernetes pod substrate for remote sandboxes (`AAF-04`, `AAF-05`) |
| `crates/agent-terraform` | Layer 2 | `Terraform`, `matches_reviewed_plan` (`crates/agent-terraform/src/lib.rs`) | Reuse as-is | Reviewed Terraform plan gate (`AAF-04`) |
| `crates/agent-bootstrap` | Layer 2 | Host bootstrap binary and library | Reuse as-is | Initial host enrollment (`AAF-05`) |
| `crates/agent-cache` | Layer 2 | Build/artifact cache helper | Reuse as-is | Builder and CI slot cache reuse (`AAF-05`) |
| `crates/agent-exec` | Layer 2 | `ledger`, `podman`, `policy`, `process`, `supervisor` | Reuse as-is | Container execution ledger (`AAF-04`, `AAF-05`) |
| `crates/agent-terminal` | Layer 2 | `direct`, `process`, `screen`, `tmux` | Reuse as-is | Local terminal attachment substrate (`AAF-05`) |
| `crates/agent-command-cli` | Layer 2 | Scoped command bridge CLI | Reuse as-is | Managed-service operator bridge (`AAF-05`) |
| `crates/agent-router-cli` | Layer 2 | Local router transport CLI | Reuse as-is | Managed stream routing inspection (`AAF-05`) |
| `crates/agent-screen-cli` | Layer 2 | Scoped screen reader CLI | Reuse as-is | Agent Doctor read-only screen observation (`AAF-06`) |
| `crates/agent-status-cli` | Layer 2 | Scoped status reporter CLI | Reuse as-is | Agent Doctor status observation (`AAF-06`) |
| `crates/plugin-harness` | Layer 3 | `HarnessAdapter`, `HarnessKind`, `CodexReleasesPolicy`, `select_codex_launch`, `dispatch_harness_hook`, `verify_claude_auth_status`, `verify_agy_readiness_probe`, `OpenCodeSession` (`crates/plugin-harness/src/lib.rs`) | Extend | Harness readiness probes and Doctor diagnostics (`AAF-06`) |
| `crates/plugin-cloud-gcp` | Layer 3 | `manifest`, `plugin_schema`, `register_plugin` (`crates/plugin-cloud-gcp/src/lib.rs`) | Reuse as-is | Cloud placement without `pcr-04` Python wrappers (`AAF-05`) |
| `crates/plugin-cloud-cloudflare` | Layer 3 | `manifest`, `plugin_schema`, `register_plugin` (`crates/plugin-cloud-cloudflare/src/lib.rs`) | Reuse as-is | Cloudflare runtime integration without `pcr-04` Python wrappers (`AAF-04`, `AAF-05`) |
| `crates/plugin-sandbox-devcontainer` | Layer 3 | `DevcontainerPlugin` (`crates/plugin-sandbox-devcontainer/src/adapter.rs`) | Extend | Egress-fenced container profiles for Isolated Release Agent (`AAF-04`) |
| `crates/plugin-sandbox-localvm` | Layer 3 | `LocalVmPlugin` (`crates/plugin-sandbox-localvm/src/adapter.rs`) | Extend | Isolated VM release profile and cleanup (`AAF-04`) |
| `crates/plugin-sandbox-kubernetes` | Layer 3 | `KubernetesPlugin` (`crates/plugin-sandbox-kubernetes/src/adapter.rs`) | Extend | NetworkPolicy-fenced release namespace profile (`AAF-04`) |
| `crates/cli` | Layer 4 | `main.rs`, `ci_ops_cmd`, `pool_cmd`, `ontology_cmd`, `turn_cmd`, `config_cmd`, `plugin_cmd`, `detached_review_cli`, `doctor`, `stale`, `trace_report`, `project_status` (`crates/cli/src/main.rs`, `crates/cli/src/ci_ops_cmd.rs`, `crates/cli/src/pool_cmd.rs`, `crates/cli/src/ontology_cmd.rs`, `crates/cli/src/detached_review_cli.rs`, `crates/cli/src/doctor.rs`) | Extend | Thin CLI entrypoints for all fleet roles (`AAF-02`..`AAF-06`) |
| `crates/dashboard-web` | Layer 4 | `auth_bg.wasm`, `graph_bg.wasm`, `platform_bg.wasm`, `status_bg.wasm` (`crates/dashboard-web/src/lib.rs`) | Extend | Read-only fleet health and Agent Doctor status views within Brotli budgets (`AAF-06`) |
| `crates/worker` | Layer 4 | Cloudflare Worker server hosting API and dashboard assets | Reuse as-is | Dual-host qualification target (`AAF-07`) |
| `crates/native` | Layer 4 | Native SQLite server hosting API and dashboard assets | Reuse as-is | Dual-host qualification target (`AAF-07`) |
| `crates/workflow-lean` | Layer 4 | `DriftSnapshot`, `verify-ontology-drift`, `qualify`, `verify-qualification` (`crates/workflow-lean/src/ontology_drift.rs`, `crates/workflow-lean/src/main.rs`) | Extend | Lean 4.36.0 proofs of signer separation, non-self-approval, non-self-closeout (`AAF-07`) |

### Explicit Extend vs. Replace decisions

- **Reuse as-is**: `tixology`, `crates/ontology`, `crates/code-search`, `crates/ticket-archive`, `crates/plugin-cloud-gcp`, `crates/plugin-cloud-cloudflare`, `crates/worker`, `crates/native`, and the supporting `crates/agent-*` substrate (`agent-supervisor`, `agent-supervisor-broker`, `agent-host`, `agent-router`, `agent-adapters`, `agent-session`, `agent-environment`, `agent-capture`, `agent-journal`, `agent-rollout`, `agent-upgrade`, `agent-services`, `agent-transport`, `agent-provider`, `agent-cloud`, `agent-localvm`, `agent-kubernetes`, `agent-terraform`, `agent-bootstrap`, `agent-cache`, `agent-exec`, `agent-terminal`, and the four `agent-*-cli` binaries). Helper-crate consolidation stays separate from `autonomous-agent-fleet-v2`.
- **Extend**: `crates/config-core`, `crates/plugin-sdk`, `crates/turn-policy`, `crates/identity`, `crates/workflow`, `crates/domain`, `crates/turn-runtime`, `crates/ci-ops` (including the unified `RCP-13` reviewer in `crates/ci-ops/src/review.rs`), `crates/ontology-ops`, `crates/pool-ops`, `crates/agentd`, `crates/agent-pool`, `crates/plugin-harness`, `crates/plugin-sandbox-devcontainer`, `crates/plugin-sandbox-localvm`, `crates/plugin-sandbox-kubernetes`, `crates/cli`, `crates/dashboard-web`, and `crates/workflow-lean`.
- **Replace**: Ad-hoc interactive controlling-session delivery loops, manual per-slot launcher shell glue, legacy cron wrapper scripts, and manual hourly status checks. This phase does **not** replace any shipped `rust-cli-platform-v2` or `crates/agent-*` Rust crate, does **not** create a duplicate `crates/reviewer` crate, and does **not** depend on Python scripts slated for retirement in `pcr-04` or `pcr-05`.

## 5. End-to-end delivery flow and wave plan (`AAF-01`..`AAF-07`)

```mermaid
sequenceDiagram
    participant CS as Controlling Session
    participant FO as Fleet Orchestrator
    participant B as Builder
    participant R as Independent Reviewer
    participant RF as Review-Fix / PR / Merge
    participant DI as Detached-Review Integrator
    participant REL as Isolated Release Agent
    participant DOC as Agent Doctor

    CS->>FO: Ingest ticket and policy updates
    FO->>B: Dispatch leased claim (slot-N signer)
    B->>R: detached-review-v1 handoff (tested SHA)
    R->>RF: changes_requested + ReviewRecord (if blocking)
    RF->>R: Fresh commit SHA for independent re-review
    R->>RF: accepted ReviewRecord (disjoint reviewer signer)
    RF->>RF: PR checks, --match-head-commit merge, ontology batch, cleanup
    RF->>DI: merge_commit evidence on base branch
    DI->>DI: Verify owner != integrator != reviewer
    DI->>FO: tix review closeout receipt
    FO->>REL: Phase-release boundary trigger
    REL->>REL: Isolated build attestations, tag sign, publish
    DOC-->>FO: Hourly + deterministic-state backstop checks
    DOC-->>CS: Redacted harness_bug findings only
```

### Phase wave plan

| Wave | Native Tix ID | Scope |
| --- | --- | --- |
| `AAF-01` | `plan-3bb78f8fc793bdb9af05d08bb6ee30f95dc1f177ede69f4066cb44593ed70b76` | Define autonomous fleet role architecture, cryptographic separation boundaries, controlling-session scope, and Rust crate reuse map (this change) |
| `AAF-02` | `plan-0d08885dd38264cafc15a071e1a283223302ad46ed30d5facfa852781f79a4df` | Build first-class Review-Fix, PR, Ontology, Merge, and Cleanup agent |
| `AAF-03` | `plan-a896a564c6239d38446f875943a0c7a4509897a5079e4834ba371cd128dba603` | Build independent Detached-Review and Integrator closeout agent |
| `AAF-04` | `plan-537cef1a73f9d3d77a9ef53d9dd8a865a9dc1eacaf89a9545dce1ed4870241c2` | Build Isolated Release Agent with separate network perspective and permissions |
| `AAF-05` | `plan-e54a3b1e131fb615465bff6a6e8744b86e94a0ecdb74a8e9abdddb4396b776e0` | Unify autonomous Fleet Orchestrator daemon and slot lifecycle controller |
| `AAF-06` | `plan-bfe5fed1d5065bf93fb2d7d2a4e9428698e50aaa15b50ec4c5ae9ebf53536b68` | Build Agent Doctor health-check backstop and self-filing harness bug detector |
| `AAF-07` | `plan-a67bf5b7101e5edd9d515b393ca0d7c31529b219e63bee8474e0d8b51936e6f0` | Qualify end-to-end autonomous fleet on dual hosts, author role skills, and lock Lean ontology proofs |

## 6. Verification

Run these commands from the repository root:

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test autonomous_agent_fleet_architecture
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
cargo test --locked --manifest-path qa/Cargo.toml --test python_migration_inventory
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml -- verify-ontology-drift --repo . --require-plugin-skills --require-enabled-registered --lean /Users/newuser/.local/opt/lean-4.36.0/bin/lean
```

# Repository instructions

## Clean up after each task

Remove temporary files, directories, Git worktrees, and other artifacts you create during builds, tests, reviews, or any other work. Apply this rule inside and outside the repository, including after a failed or interrupted run. Remove each item as soon as its last user finishes. After a PR merges, remove its worktrees with `git worktree remove` and verify the result with `git worktree list`.

Before removal, check for uncommitted work and for processes or scheduled jobs that still use the item. Preserve user files, requested deliverables, and required evidence. If an item must stay temporarily, record its path, the reason, and who will remove it when that dependency ends.

For a foreground review or test that needs a clean copy of one commit, run
`python3 qa/disposable_checkout.py COMMIT -- COMMAND ARGS` from the repository
root. Inspect the exact commit that the command prints. The temporary checkout
has no configured remote. The command receives no standard input. Put
verification outputs that must survive the run in the task's evidence location.
Run commands that keep all subprocesses in the same process group. The helper
cleans up after SIGHUP, SIGINT, and SIGTERM. A crash or a different terminating
signal can leave the command running and the directory on disk. Find those
directories by the `tix-disposable-checkout-` prefix. Check for live processes
before you remove them.

Before you create a linked worktree for implementation, record its full path,
branch, starting commit, and cleanup owner on the task. Add the PR number when
it is available. At closeout, check the PR state and its final head. A squash
merge changes the commit SHA on the base branch. A merged PR with a final head
equal to the checked-out commit is evidence that the PR contains that commit.
Check that the merge commit is on the base branch. Check the worktree for local
changes and live users before you remove it. If the checks fail, record the
reason and the next action on the task.

## Write documentation in Simplified Technical English

Use ASD-STE100 for all project documentation. Apply its writing rules and dictionary when you write or revise text. Use the same technical name for the same item. Give one instruction per sentence. Keep commands, identifiers, and quoted output exact. During review, check the approved meaning of each word and the use of project-specific technical names. Use the [official ASD-STE100 standard](https://www.asd-ste100.org/assets/files/ASD-STE100_ISSUE9.pdf).

## Choose a queue read

For a question about tix, show unfinished work by default. Run `tix list --json`.
Include blocked, deferred, claimed, held and review work. Exclude completed and
resolved tix. Follow each nonempty next cursor with `--cursor` and the same filters
when the question needs all pages. Report any limits on read access.

For new tix in a named batch, keep the request inside that batch. For example,
use `tix list --phase delivery --json` for the delivery phase. For a named branch,
use `tix list --path /task/delivery/ --json`. If the batch specifies exact IDs,
use only those IDs. For an explicit status request, run `tix status ID` once
for each named ID. It returns JSON. Do not replace a batch with all open tix.

Use `tix ready` only for dispatch. An empty result can omit unfinished work.
A queue question gives no permission to claim work. Avoid a forest export or
a status sweep for routine questions. Include closed history only for an
explicit history request, an audit or troubleshooting. For a completion audit,
use `tix list --completed-only --json`.

## Work on the live dev project

Use project `tixology` at `https://tix.dev.epiphytic.org` for this repository's tix, claims, comments and completion. Use the enrolled primary checkout for queue reads. The CLI selects the enrolled server, project and repository signer from any subdirectory.

For a linked worktree, have the supervisor use the [worktree-setup skill](integrations/agent-turn/skills/worktree-setup/SKILL.md) before handing it to a worker. Use `tix init --worktree --task TASK_ID` for a tix, or `--phase PHASE_ID` for a delegable subtree. Use `--full` only when the supervisor explicitly assigns the repository's complete permission set. The worker can then read the assignment. Claim work only on explicit dispatch. See the [CLI setup guide](crates/cli/README.md#git-worktrees) for first-time global and repository enrollment.

Start interactive Tix coding sessions from the enrolled checkout with `tix codex` (or `tix session run -- codex` on earlier releases). Reuse a verified session for the life of the host. Keep one separate signing session per enrolled worker. Never copy a session between workers.

Before claiming in Codex, follow the [bound-session launch instructions](integrations/agent-turn/README.md#claim-and-launch) so the hook has a private binding. For a manual session use `tix claim-next --lease-seconds 900`, keep the returned token private in `TIXOLOGY_LEASE_TOKEN`, and renew before expiry with `tix heartbeat TASK_ID --lease-seconds 900`. Check the returned tix and its status when a claim resumes. See the [tix loop](docs/task-loop.md#work-a-lease) for completion and lease handling. Install `agent-turn@tixology` in the user marketplace and review its Stop and PostToolUse hooks in `/hooks`. Record progress on the live tix and complete it after verification.

At dispatch, assign a shared `TIXOLOGY_RECOVERY_RUN_ID` and record the run start in Unix epoch milliseconds. After execution, including successful runs, the main agent runs `tix trace recovery-report --run-id "$TIXOLOGY_RECOVERY_RUN_ID"` for each participating checkout and project and checks `--local` for failures before target selection. Use `--since-ms START_MS` for workers started without a run ID. Check the report for recovered interruptions, repeated failures, exhausted waits, and uncertain writes. Reconcile uncertain writes against server receipts before retrying, and record recurring or unresolved problems on the supervising tix. Include the review outcome and any gaps in log coverage in the handoff.

### Recover a lost tix

Apply this rule each time a workflow plugin loses a tix. A tix is lost when the current worker has stopped and no eligible next role can take it, or when the expected handoff has no durable receipt.

1. Open an investigation tix on dev. Link the affected tix, workflow version, run ID, last confirmed transition, and expected next role. If the same incident already has an investigation, add the new evidence there.
2. Use the debug logs, claim generation, worker exit record, and signed server receipts to reconstruct the transition. Remove secrets and lease tokens from the evidence. Record the root cause in the investigation.
3. Preserve the worker's changes. Recover the tix through the authorized workflow. Verify the next role can receive it or confirm its terminal state.
4. Reproduce the failure in a handoff test. Correct the workflow plugin or its underlying transition code. Test the successful handoff and the failure and recovery paths. Verify that a repeated delivery has only one effect.
5. Close the investigation after independent review, passing tests, and a verified handoff with the corrected workflow on dev.

At each hourly check, compare signed receipts and actual worker activity with the previous check. Check all required roles, including review, approval, and integration. Apply the incident rule to each new loss. Dispatch eligible work within the phase limit.

Use only Tix to track epics, phases, and tasks for this repository. Use the native Tix ID from `ready` or the claim for subsequent commands.

Keep the reviewed Turtle files and PR history in Git for every change.
Use one trusted Dev coordinator for publication. After each main merge,
at phase close and at least hourly while a publication is pending, run
the [batch procedure](docs/ontology/README.md#batch-dev-publication).
Use a complete clone with a current publisher. Fetch main first.

```sh
git fetch origin main
tix session run --no-prompt -- python3 -B deploy/cloudflare/ontology_batch.py tick \
  --origin https://tix.dev.epiphytic.org --project tixology
```

Use `flush` for an urgent correction or a phase ending without release notes.
Use `status` to compare the receipt to remote main without graph writes.
Reuse `/spec/repository/` sources `specification` and `vocabulary`.
Use an explicit conflict policy for reviewed replacements. Compare the
Turtle export to the reviewed graph when investigating a readback mismatch. The coordinator must
keep failed readbacks pending and reconcile before announcing a revision.
Verify agent-turn 0.11.0 or later with the on-demand reader before activating
a staged specification. Keep deployment credentials off hosted CI.

## Deploy to dev for testing

The maintainer authorizes agents to deploy to dev at any time for testing. You may select any release or reviewed main revision and run scoped canaries without asking again. Use the repository Terraform workflow with the dev profile and its R2 state. Check the target and the saved plan before applying it. Record the deployed Git revision and the canary result on the relevant tix. Production deployments require separate explicit authorization.

## Test plugin changes from the current checkout

Whenever you change the agent-turn plugin or its marketplace entry, refresh the local test installation **before testing**, including after edits that keep the same plugin version. Run the following in the worktree containing the change. Keep the same `CODEX_HOME` when starting the Codex test session.

```sh
repo=$(git rev-parse --show-toplevel)
export CODEX_HOME="$(git rev-parse --absolute-git-dir)/tixology-plugin-test"
mkdir -p -m 700 "$CODEX_HOME"
codex plugin marketplace add "$repo" &&
  installed=$(codex plugin add agent-turn@tixology --json | jq -er .installedPath) &&
  diff -qr -x __pycache__ "$repo/integrations/agent-turn" "$installed"
```

Codex copies the plugin from the local marketplace into its cache. If the cache still differs, run `codex plugin remove agent-turn@tixology` in that test home and repeat the installation and comparison. Once they match, start a fresh Codex process and exercise the changed hook or skill. For Claude Code, start a fresh session with `claude --plugin-dir "$repo/integrations/agent-turn"` to load the worktree directory directly.

## Maintain the specification and history ontologies

For **every repository update**, including changes to code, tests, configuration, documentation, or the ontologies themselves, assign an ontology-maintenance subagent before finishing the change. Give it the base revision, the complete change diff (including pending work), relevant tests, and the PR URL when available. Ask it to reconcile **both** graphs in the same change.

- In the relevant module imported by `docs/ontology/specification.ttl`, update the affected capability, its parent, its observable contract, and its implementation and verification links. Preserve stable capability IRIs and `rdfs:seeAlso` cross-links across edits and renames. Keep `rdfs:comment` concise and link exact `tx:implementedBy` and `tx:verifiedBy` paths. The expanded single-stage publication budget allows up to 20,480 statements, 5 MiB of wire N-Triples, and 128 parts; if the graph approaches that ceiling, shard topic modules instead of stripping cross-links. If behavior and evidence are unchanged, the subagent should report why the existing entries still apply.
- In the relevant module imported by `docs/ontology/history.ttl`, record what changed, the affected capability IRIs, and supported design decisions, with primary evidence. Use one PR node per PR. Reuse its stable IRI when its title, state, or merge metadata becomes available. For a change awaiting a PR number, use a stable change IRI and associate the actual PR when opened. For changes landing directly on the base branch, cite the actual commit.
- At the start of each update, have the subagent reconcile previously open entries against GitHub and the base branch. Add the exact merge commit and merge time only after merge. Retain superseded decisions and link their replacements. The history entry describing an ontology maintenance change also covers edits made to that entry.
- Review the subagent's patch, check its evidence against the diff, tests and PR metadata, and run `cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology`. Include the ontology changes in the same PR. Clean up any temporary subagent worktrees after integration.

<!-- SEMBLE_START -->
## Semble Code Search

A `semble` MCP server is available with two tools:
- `mcp__semble__search` — search the codebase with a natural-language or code query.
- `mcp__semble__find_related` — find code similar to a specific file and line.

Use `mcp__semble__search` to find where something is implemented — instead of using Grep or Glob to discover files. After semble returns the file and line, navigate there directly and read that file. Do not grep for the same content again.

Pass `--content docs` to search documentation and prose, `--content config` for config files, or `--content all` to search code, docs, and config together.

For CLI fallback or sub-agents without MCP access, use:

```bash
semble search "authentication flow" ./my-project --max-snippet-lines 10
semble search "deployment guide" ./my-project --content docs
semble search "database host port" ./my-project --content config
semble find-related src/auth.py 42 ./my-project
semble search "save model to disk" ./my-project --top-k 10
```

The index is built on first run and cached automatically. If `semble` is not on `$PATH`, use `uvx --from "semble[mcp]" semble`.

### Workflow

1. Call `mcp__semble__search` with a query describing what the code does or its name. The tool returns results with 10 lines of context each (function/class signature + first body lines, enough to confirm the location).
2. Navigate directly to the top result's file and line. Read only the function or class at that location.
3. Make the edit. Do not re-search or grep for the same content.
4. Use `--content docs` for documentation, `--content config` for config files, or `--content all` for everything.
5. Optionally use `mcp__semble__find_related` with `file_path` and `line` to discover similar code elsewhere.
6. Use Grep only when you need every occurrence of a literal string across the whole repo (e.g., all callers of a renamed function).
<!-- SEMBLE_END -->

## Code and ontology search

Run `tix code search "<query>" --limit 5` first to find existing functions,
files, and linked specification capabilities in the local checkout. It uses the
modular, WASM-compatible Rust `tixology-code-search` crate with a live
incremental cache, ranks implementation code and specification capabilities
above tests and history, and outputs one concise line per hit. Add `--path`,
`--lang`, `--kind`, `--excerpt`, or `--json` as needed.

Run `tix search "<query>" --path /spec/repository/ --limit 5` (or omit
`--path`) to search published server-side RDF ontologies together with specs,
history, unfinished tix, substantive comments, and live memory.

Use Semble for semantic similarity outside indexed languages. Keep Grep for
exhaustive literal searches across the whole repository. Pass
`--strict-manifest` to `tix code search` only when you explicitly require the
verified v2 `docs/ontology/code/manifest/root.json` index.

`.tixology/code-search.json` enables bounded, privacy-safe search debug
telemetry (`tix code telemetry`) and the optional self-stopping Code Search
Improver (`tix code improver`). The improver enforces an anti-overfitting gate,
mandatory before/after proof without held-out regression, and automatic dual
shutoff after 6 consecutive no-improvement runs. Published comparative benchmark
results are tracked in `docs/benchmarks/code-search.md` and
`docs/benchmarks/code-search.json`; every search or ontology improvement ticket
and PR must re-run `python3 -B qa/code_search_comparative_benchmark.py
--update-published` and preserve previous commit-tagged rows in the progression
history table.

## Branch finishing preference

After successful verification, always push the feature branch and create a
pull request against its base branch. Do not present the integration-options
menu unless pushing or creating the pull request is impossible, or the user
explicitly requests another outcome. For this repository, the maintainer authorizes merging a PR once a reviewer has reviewed the current changes under the policy below, blocking findings are resolved, and required tests pass. Verify the PR head and use a head-conditional merge. Respect branch protection and explicit holds.

## Build and review preferences

Track each phase in the live dev project. Use Sol subagents for Rust implementation, with one isolated Git worktree per subagent. Give each agent ownership of specific files and interfaces. Integrate verified commits into the feature branch and remove each temporary worktree as soon as its work is integrated.

Run credential integration tests in a disposable Linux Secret Service or an isolated macOS VM. On a developer Mac, use the mocked fixture checks. A fixture password dialog is a test failure. Stop the run and record it.

Use test-driven development. Run each new behavior test and observe the expected failure before implementing it. Verify observable claims with reproducible tests on SQLite and local workerd when both hosts are affected. Profile representative workloads and configured limits, and record commands, workload sizes, and measured results.

Use agy with Neon as the preferred reviewer for the plan and each implementation phase. Claude Code with Opus is also sufficient. Use one reviewer in auto mode with access to run tests. Record the reviewer, model, revision, and findings. Verify findings against the implementation, apply relevant fixes, and rerun the affected checks before continuing. Push validated work and open a pull request promptly. Apply the merge authorization in the branch finishing preference above.

## Start from an execution brief

Use the current signed brief for the assignment, status and applicable rules.
Check the effective revision and the required policy first.
Use the supplied next action when it agrees with those checks and the available evidence.
A new lease can change the generation without changing the assigned revision.
Use the previous worker's report as evidence for that revision.
A generation change alone requires no reconciliation.
Keep a pending revision, a conflicting handoff or an uncertain receipt separate from confirmed progress.
Resolve the specific uncertainty before you change a file.
Preserve unrelated edits.

Use the task and the source first.
Skip optional lookups when they give enough information for the next action.
Use one narrow Tix query if missing project knowledge blocks a decision.
Stop when the evidence answers the question.
Read the assignment again only when it is missing, incomplete or out of date.

## Give each workflow agent its next Tix commands

At startup and after each handoff, tell each agent its role, its current assignment or queue, and how to find the next information it needs. Put these instructions in the first input the agent receives. Use commands that the installed CLI supports and the signed role can run. Fill in known tix and proposal IDs. Explain what to look for in the result and how to continue when a page or queue is empty.

For a claimed tix, show how to read the assignment, check its current status, read later comments, and find the authorized project specification and pinned rules. For a reviewer, approver, coordinator, or integrator, give the commands for that role's queue, evidence, and next handoff. Each role uses its own identity. Test the first input in a fresh host and execute the advertised reads with the same scoped identity. Include a case where a required source is missing or unreadable.

## Qualify workflow packages and harness plugins

Ship a reproducible handoff suite with every workflow package and its harness plugins. Exercise every role boundary on its happy path and after a worker dies before or after committing the handoff. Include disconnect and replay, duplicate delivery, stale revision, expired lease and loss of the response after a successful write. Start a replacement worker with fresh context. Assert the expected state, role, artifact revision, queue membership and evidence and receipt counts. Test optional gates both enabled and disabled. Apply these checks to shared and user-supplied packages before enabling them in a managed project.

Keep transition selection, eligibility, retries and evidence checks in deterministic code. Give tests an explicit clock and event sequence. Harness plugins translate host events into typed inputs and render the authorized next action. Require independent scoped decisions where the workflow calls for judgment.

For critical transition invariants, consider a Lean model with a checked refinement boundary. Identify the property, assumptions, model-to-Rust mapping and executable conformance fixtures. Describe precisely what each proof covers. Continue host and crash-recovery tests for I/O behavior outside the model.

## Trigger a CLI release

Use Angular commit messages. Keep the change type in the squash title.
Include the breaking-change footer when applicable. The highest change
type since the last stable release sets one version increment for the phase.

| Intended change | Example commit message | Version increment |
| --- | --- | --- |
| Incompatible CLI or API change | `feat(cli)!: replace the init arguments`, or a `BREAKING CHANGE: ...` footer | Major |
| New feature | `feat(cli): add a profile selector` | Minor |
| Fix, maintenance, or documentation | `fix(cli): preserve the selected profile` or `docs: explain local setup` | Patch |

At the end of a build phase, run `gh workflow run prepare-release.yml --ref main`.
Check the summary for the branch name. Inspect the notes in `releases/vX.Y.Z.md`.
Use the command in the summary to open the PR with the `phase-release` label.
Add the ontology records. Do not include other changes in the release PR.
If main changes before merge, close the stale PR. Delete its branch and
prepare a new PR. Check the label and the preview on the current base.
Use a squash merge or a merge commit.

The main push starts the release only for changes to release notes.
The selector checks the merged PR and the notes against the previous tag.
The workflow runs the full suite on the release commit. Separate jobs
cover the installer, RDF preflight, handoffs, Lean, unit tests, lint,
native and Worker conformance, preview on both hosts, parity and profiling.
Read the summaries and log artifacts in the run. Maintain `RELEASE_INPUTS` in
`.github/scripts/release.py` for compiler dependency checks.

Let the workflow create the tag and publish the release. Check the merge
SHA, the tag and the four binary attestations. If a job fails, inspect the
logs. Use `gh run rerun RUN_ID --failed` for a transient failure.
GitHub keeps the successful jobs for that run. Check the source tree
and pinned image in the suite logs. Never transfer a result to a different
commit, image or workflow. Preserve the original
tag and published asset bytes. For a code failure before tag creation,
merge the fix and prepare a new PR from main. Delete the old release
branch first. Resolve the failure before the next phase.

After successful stable publication, run the
[release adoption command](docs/workflow/codex-plugin-release-selection.md#verify-adoption-after-stable-publication)
on the enrolled machine. Check the receipt. If Codex reports a native trust
hold, complete native review and run the command again.

Always install the latest stable Tix CLI locally after each release so the
local environment dogfoods the current release. Once publication and
provenance checks pass, run `bash setup.sh` from the verified release
checkout (preserving `TIX_LOCAL_DEVELOPER_ID_SHA1` when configured on
macOS). Outside the checkout, run `tix --version` and `tixology --version`
and confirm both match the latest stable tag. Resolve any installation or
version mismatch before closing the release.

Run release and installer checks on the Epiphytic self-hosted fleet defined in [Epiphytic/.github](https://github.com/Epiphytic/.github/blob/main/.github/workflows/test-self-hosted-runners.yml). Use the `epiphytic-ci` runner group with the appropriate platform labels. The release workflow builds both macOS architectures on Apple Silicon. Keep the installer's signed provenance checks aligned with the release workflow and runner policy.

The maintainer authorizes agents to diagnose, fix, and test the Epiphytic private runners whenever needed. Use the local runner configuration in `~/repos/Epiphytic/.github`. You can apply verified runner repairs without asking the maintainer again. Check that the fleet can admit and finish jobs after the repair. Record the cause, tests, and recovery result on the affected tix.

## Refresh the Linux CI images

Update `.github/ci/Dockerfile` in a PR. A merge starts `ci-images.yml`.
Check the offline tests on both platforms. Copy the AMD64 and ARM64
digests from the job summaries to a second PR. Update the image and
cache inputs together. Keep Lean and profiling on AMD64.
Use Ubuntu 22.04 for Linux release binaries and RDF platform tests.

The Rust cache contains Cargo sources and compiler outputs. The event,
Git ref, architecture, image, suite and lock files limit reuse. Do not put
credentials or test results in this cache. Each phase job uses a fresh
checkout. A Worker suite can reuse a successful build in the same process
while the source and configuration stay fixed.

## Modular Rust CLI, central configuration, and plugin architecture

Follow these rules in new work to limit technical debt during the Python-to-Rust
transition. The planned work is in
[docs/plans/rust-cli-platform-phase.json](docs/plans/rust-cli-platform-phase.json).

- Prefer modular Rust workspace crates over new runtime Python scripts.
- Keep CLI command entrypoints thin.
- Identify validation, schema, policy, and projection logic that the web UI also
  uses. Compile this logic to WebAssembly (`wasm32-unknown-unknown`). Use the
  same crate in `crates/cli` and `crates/dashboard-web`.
- Store frequently changed mappings in external versioned schemas and
  configuration files. Examples include harness tool and event tables, model and
  argument presets, and cloud or sandbox profiles. Do not hardcode these
  mappings.
- Route runtime configuration through central configuration. Examples include
  agent counts, agent arguments, orchestrators, execution placement, cloud
  connections, GCP projects, and sandbox settings. Do not add new single-purpose
  scripts or scattered environment variables for these parameters.
- Treat each coding harness, cloud provider, sandbox runtime, and event bridge
  as a plugin. Use one manifest schema, one lifecycle contract, one preflight
  pattern, and shared conformance tests for every plugin.
- Provide a clear authoring guide, template, and standard directory layout for
  new plugins.
- Ship a dedicated `SKILL.md` for each supported coding harness, cloud plugin,
  and sandbox plugin. Document common usage, configuration keys, and checks.
- Keep `docs/ontology/` synchronized with code, schemas, plugins, and skills.
- Maintain Lean 4 proofs and conformance tests in `crates/workflow-lean` to
  detect drift between the ontology and the implementation.

RCP-01 through RCP-13 (including central configuration, shared plugin
manifests, and Lean 4 drift proofs) are shipped. Continue to follow these
rules:

- Do not add new runtime Python scripts when a Rust crate can do the work.
- Do not add new scattered environment variables or host-specific hook paths.
- Keep new schemas, plugin files, and ontology updates aligned with the shipped
  layout.

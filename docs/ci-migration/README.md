# CI migration source contract (MCI-01)

GitHub Actions remains authoritative. This is a proposed translation for MCI-05
through MCI-09. Nothing here enables a runner or authorizes publication.

Use a full clone with Python 3.11+ and PyYAML 6.0.3. Run from the root.
Build `tix` first (`cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix`)
and set either `TIXOLOGY_TEST_TIX_BIN=/path/to/tix` or `CARGO_TARGET_DIR` (the retained
`docs/ci-migration/test_{prepare_preview,publish_migration,shadow}.py` suites do not search `PATH`).

```sh
uv run --no-project --with pyyaml==6.0.3 python3 -B -m unittest discover -s docs/ci-migration
tix ci migration inventory | jq '.jobs'
git fetch origin main
diff -u <(tix ci migration inventory) <(tix ci migration inventory --git-ref origin/main)
gh api repos/Epiphytic/tixology/rules/branches/main
gh api repos/Epiphytic/tixology/branches/main/protection/required_status_checks
```

The default is main at 6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a.
On 2026-12-24 the first API returned pull_request, non_fast_forward and
deletion. The classic protection endpoint returned 404 Branch not protected.
No named required status appeared. Preserve PR review and check consumers.
Before cutover save fresh authorized responses, compare App IDs and names,
inspect every input diff and block on unknown policy, parsing failures or
unmapped changes. Rehearse against the exact candidate SHA.

## Reading the mapping

Join each jobs entry by workflow stem and job ID to workflows[stem].jobs[id].
The target prefix is the destination MCI ticket. Eight workflows produce 16
definitions and 33 rows including three call sites. A call expands the named
workflow under its caller's event, SHA and permission ceiling. Count leaf
work once per invocation. JSON preserves source expressions and scalar
spellings as strings, including false and empty values. Evaluate with GitHub
semantics before scheduling. Never coerce the string false by truthiness.

| Source in export | Required Tix translation and gate |
| --- | --- |
| on, if, paths, types, branches | Trusted event adapter verifies repository, base, head and changed paths. Map PR events to revision-specific ready_for_ci requests, main pushes to immutable commit requests and dispatch to authorized operator requests. Preserve same-repo and main guards, labels and skipped outcomes. Deduplicate by event, revision and plan digest. |
| concurrency, strategy, needs, calls, outputs | Scheduler uses exact group expressions, replaces pending jobs and cancels running leases only under source cancellation policy. First PR trials supersede by number, retries use their own group. Preview supersedes per PR. Serialize images per ref and releases per SHA. Retain run and attempt distinctions in nested groups. Expand rows with original fail-fast behavior. Resolve dependency results and typed outputs before conditional assignment. |
| runs-on, container, options, timeout-minutes | Bind each row to epiphytic-ci platform labels, image digest and isolation settings including tmpfs. Match Apple Silicon for both Darwin targets. Linux offline guests cannot substitute for macOS, network installs or privileged image builds. Pin mutable Ubuntu tags and live apt/npm inputs in approved profiles. Split jobs beyond 900 seconds into verified checkpoints or qualify renewal before use. |
| permissions, env, secrets, with | Each permission is a maximum for the trusted adapter. Preserve narrower caller limits. Bind token references to scoped broker operations for checkout, PR reads, package pulls, registry writes, branch creation, OIDC attestation and publication. No tokens in guests, caches or logs. Deny fork writes and stale heads. |
| steps, defaults, actions, inputs | Run ordered shell commands with matching shell, cwd, environment, exit handling and step predicates. Checkout maps to exact ref and history depth with ephemeral credentials. Resolve local rust-cache via actions, preserving key, paths, limits and trust partition. inputs maps every tracked path to Git mode, type and object ID, including Dockerfile, Make targets, QA, setup and transitive scripts. Inspect with git cat-file before approving profiles. |
| upload/download, attest, summaries, logs | Require a separate validated artifact store with exact names, selectors, retention, hashes and producer receipts. Preserve quality diagnostics on failure. Map summaries to sanitized check reports and signed receipts to archived logs. Guest logs alone cannot carry binaries. Require independent provenance verification and installer trust migration before replacing actions/attest. |

MCI-05 must qualify the listener, assignment, receipt and GitHub check bridge
against [the check schema](../checks/v1.schema.json). MCI-06 owns GHCR
digests consumed by smoke and quality and native file qualification (see
[images.md](images.md)). MCI-07
owns nested checks consumed by PRs and release; see
[the MCI-07 conversion contract](checks.md). MCI-08 hands the new notes
branch to the human PR author and validates the labeled PR. MCI-09 consumes
select outputs and successful checks, stages four binaries and the plugin
bundle for installers and adoption. Preserve existing tag and bytes on retry.
MCI-14 privacy review gates public signatures. Follow the
[measurement protocol](benchmark.md) before deciding parity.

## Recovery

MCI-11 requires duplicate, interrupted, fork, stale and rerun drills.
The repository administrator owns event delivery and protection. The
release operator owns the publishing lock and asset reconciliation. Record
named on-call holders before MCI-12. On any wrong verdict, privilege leak,
missing receipt, digest mismatch or failed performance gate freeze native
dispatch and publishing immediately. Within 15 minutes drain or revoke
leases, reconcile outstanding writes by SHA and tag, restore reviewed
Actions definitions and validate original App checks before retiring the
native requirement. Preserve protection throughout. Transfer the single
publisher lock only after proving the old writer stopped. If uncertain,
keep writes frozen and escalate. Resume only missing work and verify install.

### Manual listener qualification

After reviewing the full main SHA, run
`gh workflow run tix-shadow.yml --ref main -f head="$sha"`.
Confirm that all three Tix shadow jobs ran at that SHA. The first step fails if main
advanced before dispatch. Skipped jobs provide no evidence.
Linux x64, Linux arm64 and Apple Silicon exercise disposable daemon and
SQLite fixtures with test keys. Run the same host suite locally without
`--host sqlite` to include workerd.

Each of four requests for 31 checks shares a single listener slot.
`submit_ack_to_claim_ack_ms` measures elapsed client time including prior
work, polling and signing. Keep this separate from server eligibility
latency and production costs. The workflow cannot establish guest isolation
for untrusted code or issue a release verdict.

### Report an individual command attempt

Use one trusted operator host with an installed Tix CLI and a read-only Tix
profile. Run the reviewed reporter outside any candidate checkout. Keep
the working directory, binary, script and inputs inaccessible to guests.
The reporter never checks out code. It does not authorize merges.

Create an operator-owned 0700 directory on persistent local storage for
the attempt. Give it two regular 0600 files.

* `trust.json` holds the [assignment record](../checks/cli.md) for
  `tix ci verify`. Use independent enrollment, signed assignment and
  admission observations. Stop if any of these are missing. Never obtain
  these values from the run being checked.
* `pin.json` holds exactly the fields below. Take these from the approved
  request, assignment and trusted repository configuration. Use full Git
  object IDs. The numeric App ID differs from the installation ID.

```json
{
  "repository": "example/repo", "repository_id": 123, "app": 456, "pr": 7,
  "base": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "head": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "tree": "cccccccccccccccccccccccccccccccccccccccc",
  "project": "example", "ticket": "task-1", "revision": 1,
  "request_id": "request-1", "run_id": "run-1", "check_id": "unit"
}
```

Verify the signature, current attempt and complete archived logs first.

```sh
python3 -I "$trusted/.github/scripts/tix_shadow.py" "$state" \
  --tix "$trusted_cli" --origin https://tix.dev.epiphytic.org --profile "$reader"
```

Local verification makes no GitHub calls. To post, append
`--publish "$token_file"` using a separate 0600 installation token file
for the intended GitHub App with Checks write, Contents read and Pull
requests read for this repository. Do not export the token. The reporter
checks the App ID on the response, so a wrong credential can create a
check before the mismatch is detected.

The command tests the signed commit tree. The open same-repository PR
and base are publication conditions. GitHub can move either ref between
the final read and POST. A completed neutral check stays on its SHA and
can appear on other PRs sharing that commit. Keep these checks out of
required contexts. Only the fixed title distinguishes pass from failure.

Reuse the same directory on every retry. An exclusive marker reserves
each attempt before POST. If the reply is lost, run the same command
to reconcile against GitHub. A missing or conflicting check after
reservation requires manual investigation. Preserve markers across
restarts and never run independent publishers with separate state.

Run `TIX_SHADOW_TEST_CLI="$(command -v tix)" uv run --no-project qa/ticket_ci_receipts.py --sqlite`
and repeat without `--sqlite` for local workerd. Run
`uv run --no-project --with pyyaml==6.0.3 python -B -m unittest discover -s docs/ci-migration`
with `TIXOLOGY_TEST_TIX_BIN` or `CARGO_TARGET_DIR` pointing at a built `tix` binary
for simulated GitHub delivery. No GitHub credentials are needed for tests.

### Admit a PR delivery to shadow CI

Use one trusted operator host and **one dedicated shadow ticket per PR**.
A profiled request can replace a passing result and prevent ticket
completion. Give the submission profile write scope only on that shadow
ticket. Keep GitHub Actions authoritative. Run the adapter from a reviewed
checkout outside the guest. Never execute scripts from the candidate PR.

Use a stable 0700 local directory per ticket. The adapter locks that
directory during submission. All writers for this ticket must use the
same directory and host. Keep the following 0600 regular files there.

* `hook.key` contains the exact GitHub webhook secret bytes (at least 32
  bytes, no added newline). `github.token` holds a separate read-only
  installation token scoped to Contents and Pull requests.
* `plan.json` contains the exact operator-approved Tix plan including
  execution profile, repository, head and tree. Supply only command checks.
  Omit empty optional arrays. Approve the workload and isolation profile
  independently before enabling dispatch. The adapter cannot approve plans.
* `admission.json` pins the ticket, PR and approved plan digest. Set
  `expires_at` to a short-lived UTC Unix time in seconds. Keep these pins
  independent of incoming webhook data.

```json
{
  "project": "example", "ticket": "shadow-7", "revision": 1,
  "pr": 7, "repository_id": 123, "expires_at": 1798110000,
  "base": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "plan_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
}
```

A trusted receiver must retain the unmodified JSON payload and its
[GitHub signature](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries).
Pass the exact X-Hub-Signature-256 value, a single LF and the original
body on standard input. The body limit is 25 MiB. The adapter consumes
one delivery per invocation and does not listen on a public port.

```sh
python3 -I "$trusted/.github/scripts/tix_event.py" "$state" --submit \
  --tix "$trusted_cli" --origin https://tix.dev.epiphytic.org \
  --profile "$shadow_writer" < "$delivery"
```

Only opened, reopened and synchronize events for open same-repository PRs
against main qualify. Use a freshly approved plan for each new head.
The event, live PR base, approved base and current main tip must agree.
When the PR still shows an older base, wait for refreshed PR metadata
and a matching delivery before submitting. Updating the pin alone cannot
resolve that mismatch. A changed base alone does not cause
a new run. Use a new plan digest when the workload depends on that base.
After a lost response replay the same input. Tix deduplicates the frozen
request independently of event headers. A superseded request cannot be
revived with the same request digest. Because the plan does not include the
PR base, re-approving the same plan gives the same digest. Use a new ticket
revision or a different plan digest for a reopened PR, base-only change, or
target-branch-only change. A PR can move during submission. A failed final
read cannot retract work already submitted. Inspect the dispatch and run
`--supersede-stale` for stale requests before proceeding. Never infer a pass
from admission.

For disposable replay set `TIX_EVENT_TEST_CLI="$(command -v tix)"`
in the receipt test commands above. Both hosts use synthetic PRs and
a test signing identity.

### Supersede a request for a stale PR

Use a dedicated shadow ticket for each PR. Keep its original plan and
admission files until you reconcile the request. Use a separate trusted
operator process. Never give the webhook receiver the operator profile.
Obtain the request ID from the original submission. Set the approval to
expire more than 60 seconds after the supersession starts.

```sh
python3 -I "$trusted/.github/scripts/tix_event.py" "$state" \
  --supersede-stale "$request_id" --tix "$trusted_cli" \
  --origin https://tix.dev.epiphytic.org --profile "$operator"
```

The command reads the PR directly from GitHub. It does not read a delivery.
It checks the request and attempt IDs against the approved plan. It
requires a closed PR, a different head or base SHA, or a new target branch.
A change to the main tip alone is insufficient.

The server records a permanent supersession timestamp. It atomically
cancels every queued, leased, or running attempt that has no receipt.
Verify guest shutdown separately. The ticket cannot complete until a newer
request passes. If the ticket is closed without a supersession timestamp,
the command still calls the supersede endpoint. Re-inspection confirms a
positive integer `superseded_at` and no active attempts. The command does
not issue individual cancel writes. After a lost reply, it re-inspects
before returning. On replay, it returns the same confirmed cancelled run IDs.

### Cancel attempts for a stale PR

Use a dedicated shadow ticket for each PR. Keep its original plan and
admission files until you reconcile the request. Use a separate trusted
operator process. Never give the webhook receiver the operator profile.
Obtain the request ID from the original submission. Set the approval to
expire more than 60 seconds after the last expected cancellation starts.

```sh
python3 -I "$trusted/.github/scripts/tix_event.py" "$state" \
  --cancel-stale "$request_id" --tix "$trusted_cli" \
  --origin https://tix.dev.epiphytic.org --profile "$operator"
```

The command reads the PR directly from GitHub. It does not read a delivery.
It checks the request and attempt IDs against the approved plan. It
requires a closed PR, a different head or base SHA, or a new target branch.
A change to the main tip alone is insufficient. The command checks the PR
again before each cancellation. GitHub and Tix can change between calls.

The output lists cancellation records confirmed during this invocation.
An empty list can mean that a previous call cancelled the attempts.
Verify guest shutdown separately. If the command fails, inspect the
request before you retry. Some cancellations can already be in effect.
Queued checks and retries can still start. Use `--supersede-stale` to stop
queued checks and retries permanently before you resume dispatch.

### Phase release preparation and preview (MCI-08)

See [prepare-preview.md](prepare-preview.md) for the review-only conversion of
`prepare-release.yml` and `release-preview.yml`, the locked offline profiles in
`tix ci migration prepare-profile` (which runs `self-check` against the
declared `phase-v1.36.0.bundle` fixture with no host `.git`), and the host-side
GitHub adapters in `.github/scripts/tix_release_prepare.py` (where
`report-preview` validates the live PR, base SHA, live `main`, and fetched
releases before reporting). Live GitHub Actions workflows stay authoritative
until MCI-12.

### Signed GitHub Release publication and native provenance (MCI-09)

See [publish.md](publish.md) for the review-only conversion of `release.yml`,
the locked offline profiles in `tix ci migration publish-profile`, the
publisher and verifier in `.github/scripts/tix_release_publish.py`, the
`setup.sh` native provenance trust policy and historical release compatibility,
and the dual-host qualification in `qa/ci_migration_publish_hosts.py`. Live
GitHub Actions workflows stay authoritative until MCI-12.

### Side-by-side parity, sample repository, and rollback runbook (MCI-11)

See [parity.md](parity.md) for the combined eight-workflow conversion check in
`tix ci migration parity-*` commands and `crates/ci-ops/tests/pcr05_parity.rs`,
event/failure/recovery drills in `docs/ci-migration/test_{event,shadow_gate,prepare_preview,publish_migration}.py`
and `crates/ci-ops/tests/pcr05_images.rs`,
separate sample repository verification,
discrepancies and resolutions (including `actions-to-tix` admission/concurrency
updates and the MCI-08 incomplete-repo guard), the tested zero-gap rollback
runbook, and dual-host qualification in `qa/ci_migration_parity_hosts.py`. Live
GitHub Actions workflows stay authoritative until MCI-12.

# Ticket checks v1

This is a wire contract with offline test vectors. It grants no authority.
Use [the schema](v1.schema.json) definitions request, run and envelope
at the corresponding boundaries. Reject unknown versions and duplicate keys.
Run `PYTHONDONTWRITEBYTECODE=1 uv run --no-project docs/checks/test_contract.py`.
Regenerate examples.json with `uv run --no-project docs/checks/vectors.py`.
The keys, policy, revision and archive hashes are synthetic. Never trust these
keys in a deployment. [Invalid cases](invalid.json) replace predicate fields
in either passing example before signing again.

## Request and execution

A transition to Ready for CI freezes one authorized request per ticket work
revision and source tree. Resolve the ordered, unique check IDs from a
trusted versioned plan. Pin toolchain, command argv, environment, inputs,
network policy and OCI digest by platform. Hash the canonical resolved plan
and policy separately. Never evaluate a shell fragment supplied by a ticket.
A command runs with its exact argv. A review launches the assigned Claude Code
Opus or Antigravity Neon session on the same isolated source. Keep the pinned
assignment in check. Record the reported harness, version and model in
review.observed. An observed mismatch requires infrastructure_error and
execution_failure. Use null if unavailable and require execution_failure. Hash the exact UTF-8 rendered prompt and the exact archived diff bytes
with SHA-256. No model fallback. Pin the inputs and invocation. Model responses
can differ between identical invocations.

Each check moves from queued to leased to running to one terminal result.
Timeout, cancellation or infrastructure failure can terminate an earlier
state. If no container started, use the reserved container ID `unstarted`
with the planned image and null exit code. Use UTC dispatch and termination
times. Keep attempts immutable. Retry by incrementing attempt with a new
run ID and current lease. Supersede on any change of inputs or PR base/head.
Atomically enforce one result per project, request, check and attempt, and
unique run IDs. Identical submissions are idempotent. Reject conflicting
submissions and stale generations. Keep runs separate from the ticket body.
Only verified passes for every current required check can advance the ticket.

## Outcomes and evidence

Record a null exit code for absent status or signal termination. Record
signal only if known. A command passes with normal exit zero and complete
evidence. Nonzero exit or signal means failed unless the supervisor reports
timeout or cancellation. Missing status without a signal or supervisor reason
means infrastructure_error. Incomplete archive takes precedence over other
outcomes and requires infrastructure_error. Record any partial manifest.
If no manifest can be retained, keep the request blocked without a receipt.

Command runs set review to null. In reviews only an explicit approved verdict
with zero blocking findings, normal zero exit and complete evidence can pass.
Changes_requested and inconclusive mean failed with normal zero exit.
Malformed output, missing verdict, unexpected model or abnormal exit means
execution_failure with infrastructure_error. Timeout and cancellation use
execution_failure with timeout and cancelled respectively. Never infer a
verdict from summary text. Verify the listener is the assigned reviewer and
independent from the author against trusted account mappings. Recheck current
base, head, diff, authorization, policy and required CI immediately before merge.

Stream all public output in order from start through termination, including
tool results, stdout, stderr and diagnostics, directly to the authorized archive.
Redact secrets before persistence. Exclude credentials and private reasoning.
Hash exact stored manifest bytes. The manifest binds the run ID, ordered chunk
digests, lengths and completion marker. Verify the manifest and every chunk
before accepting success. Apply project retention and access policy on reads.
Store the signed metadata, bounded summary and archive reference on the run.
Keep the last 10 redacted error lines per log stream in the archive summary
by default, configurable from 0 to 20. For the signed receipt, combine the
retained lines in archive order and apply the configured limit once across
the whole run. Also limit the canonical JSON array to the bytes remaining
after accounting for every other field in the 8192-byte signed payload.
Count the array brackets, string quotes, separators, and escapes. Set
truncated when dropping or shortening lines to fit either limit. Never
truncate identity fields or verdicts. Fail closed if the remaining budget
cannot hold an empty array or if the complete payload still exceeds its
limit.

## Signed bytes

Canonicalize requests and in-toto statements as UTF-8 JSON with no whitespace,
keys sorted by Unicode code point, no normalization, literal non-ASCII, and
the escaping of Python json.dumps with ensure_ascii=False. Only schema integer
fields permit numbers. Use decimal without fractions, exponent or negative zero.
The request digest covers the complete canonical request. Copy all shared
fields exactly and include the selected check. The single subject must match
the archive manifest name and SHA-256. Use predicateType
`https://tixology.org/check/v1` as the versioned domain.

Follow the [Tix evidence convention](../../crates/identity/src/evidence.rs)
with a distinct typed signer for checks. Use DSSE with payload type
`application/vnd.in-toto+json` and exactly one BIP-340 signature over
SHA-256 of DSSE PAE of that media type and the complete canonical statement.
Use standard padded base64. Limit decoded payload to 8192 bytes and wire
envelope to 16384 bytes. Check byte limits independently of schema character
limits. Validate the npub checksum and compare the decoded x-only public key
to both keyid (lowercase hex) and the independently authorized listener key
for this assignment and generation. Never derive trust from the envelope.
Verify signature, request binding, live lease, expiry, replay protection,
policy and archive before admitting a run. The vector verifier demonstrates
only the fixed test assignment and cannot perform live checks.

## Local CI listener control

Add a `ci` object to an entry in the daemon's private `config.json` to
enroll a CI listener. Set `npub` to the listener's public key. Set
`issuer_npub` to the public key of the authority that issues its assignments.
Use a different key for each listener and for the issuer. Set `audience`
to the intended host identifier. Set `capacity` to an integer from 1 to
32. In `bindings`, give each approved combination of `project`,
`policy_sha256`, `check`, `platform`, and `image`. Use an image digest
with the `sha256:` prefix. All bindings for a listener must name the same
project. Dispatch sequences are scoped to the project. Use separate listeners
with separate keys for other projects. Before upgrading, use the existing
daemon to drain and reconcile any multi-project listener, then split its
enrollment. The upgraded daemon rejects mixed-project configurations at
startup.

Apply the configuration with `tix agent configure --root ROOT`. Use
`tix agent ci-listener --root ROOT ID --input FILE` with an owned mode 0600
JSON file for host operations. Use `{"action":"status"}` to read the mode,
generation, capacity, and active run IDs. Before `resume`, make sure that
the host can run the configured checks. Use `pause` to suspend admission.
Use `drain` before you change an enrollment. Wait for its active operations
to finish before you apply the update.

The host reserves capacity before it starts a guest. Use the
`Assignment::signing_request` binding in the agent daemon crate to prepare
the issuer and listener signatures for `reserve`. Issue assignments with
a strictly increasing sequence for each listener generation. Use the
current project check policy and an exclusive expiry. Keep the private keys
and daemon socket on the host. After execution ends, use `finish` with the
same assignment to release capacity.

Use `revoke` to invalidate the current generation. A forced restart also
invalidates that generation. In recovery, inspect the active run IDs.
Stop each remaining guest and reconcile its lease with the issuer. Then
apply `{"action":"reconcile","run":"RUN_ID"}` for that run. Resume after
all pending operations are reconciled. The daemon records admission and
recovery state. The host controls the guest and the issuer controls the
project lease.

## Project dispatch

The project operator approves plans with signed `POST /projects/{project}/ci/plans`.
Set `execution_sha256` and `policy_sha256` to the `plan_sha256` and
`policy_sha256` from the CI setup bundle's `ci.lock.json`. In `execution`,
include the CI setup bundle approval digest as `approval`, the pinned
`devcontainer` (repository, version, commit and platform), the `image` digest
and `error_tail_limit`. Copy the platform and the image's digest suffix from
the lock. For each command check, copy `check_id`, `version` and `argv`
from the lock and set `kind` to `command`. The project plan digest binds
this mapping, the full lock plan digest, and the bundle approval. A plan may
list `optional_checks`. A profiled plan includes at least one required check.
A request for such a plan includes every required check and can select any
subset of its optional checks. Selection order fixes dispatch order within the
request. Existing plans without execution profiles remain readable.

Enroll a listener with signed operator `POST /projects/{project}/ci/listeners`.
Use its daemon ID as `id`, its `npub` and lowercase hex `principal`, the
issuer's `issuer_npub` and `issuer_principal`, and the daemon's `audience`,
`generation`, `capacity` and `bindings`. Set `lease_seconds` from 1 to 900
and `archive_retention_seconds` from 1 to 31,536,000. The 900-second ceiling
comes from the daemon assignment contract. Increase the generation
when changing enrollment or recovering the daemon. When the generation
changes, outstanding leases from the previous generation count against
capacity until they expire.

The enrolled listener signs `POST /projects/{project}/ci/ready` with its
`listener` ID and `generation` to pull one offer. The offer includes the
frozen request, execution profile, `execution_sha256` and operation ID. The
poll records listener availability for one minute. The issuer and listener sign the proposed
assignment using the local listener's assignment format. Submit the signed
assignment to `POST /projects/{project}/ci/claim` as the listener. A claim
can lose a race or expire before acceptance. Only start work after project
claim and daemon admission both succeed. The runner verifies the bundle
approval, lock plan and policy digests, image and platform and the selected
command projection before starting the guest. It also requires the selected
check's timeout plus 10 seconds to fit in the remaining lease. The runner
reads the timeout from the approved lock. Allow for time spent signing and
claiming the offer when choosing a lease duration.

Use signed listener `POST /projects/{project}/ci/update` with `run_id`,
`generation` and `state` to record running, timeout, cancellation or
infrastructure failure. Stop the guest before reporting termination. A
listener can report termination for a superseded ticket request while its
assignment is still valid. A listener can acknowledge an already-recorded
`cancelled` state after its lease expires. An expired attempt that is not
already `cancelled` cannot be moved to `cancelled` by the listener. Operator
cancellation keeps capacity reserved until the listener confirms the stop or
the lease expires. An expired lease or retryable failure can produce a fresh
run for the same operation, up to three attempts. The ticket's signed
`GET /tasks/{ticket}/ci/requests/{request}/dispatch` shows current eligibility,
per-check state, and `superseded_at` when an operator has permanently
superseded the request. Passing status requires verified passes for the current
request's required checks.

A project operator can read queue and capacity telemetry with signed
`GET /projects/{project}/ci/queue`. The response omits listener and issuer
identities. It reports the project capacity limit, active leases, leased and
running checks, unconfirmed cancellations, available capacity, and
dispatch-eligible queued checks. It also reports per-listener capacity,
freshness, and platform counts. For queue wait, it reports the oldest known
eligibility timestamp and wait duration in milliseconds, plus the count of
queued checks whose eligibility timestamp is unknown. Pre-migration requests
without `recorded_at` and retryable timeout or infrastructure error receipts
without an operator rerun count as unknown instead of using an estimated time.

## Receipt admission

An operator-approved plan may include `review_accounts`. Each key is a
`pr_review` check ID. Its value contains `author` and `reviewer`, the
stable account identifiers corresponding to the npubs in that check.
Use provider-qualified identifiers from trusted account records, such as
`github/12345`. The operator attests to the correspondence when approving
the plan. The server dispatches a review only when this mapping identifies
two distinct accounts and the assigned listener is the reviewer.

The archive writer uses the assigned run scope, the frozen policy digest,
and the retention deadline in UTC seconds. Calculate that deadline as
`floor(assignment.issued_at / 1000) + archive_retention_seconds`. Use the
archive manifest object's key as the signed manifest name. Apply the approved
summary limit to the authenticated log using
`Statement::error_tail_array_budget` and `LogSummary::receipt_tail`. Budget
with the JSON encoding of `truncated` set to false first. If truncation is
required, recompute with true and keep the shorter tail if the extra byte
would otherwise allow a complete tail.

The listener signs the full check statement using the `checks` feature in
`tixology-identity`, then makes an authenticated
`POST /projects/{project}/ci/receipts` with exactly `run_id`,
`archive_key_version`, and `envelope`. Send the envelope as a JSON string
containing its exact UTF-8 DSSE document. The server uses the active key version
from its archive configuration to authenticate the retained manifest and
every ordered chunk, then rechecks the current request, lease, listener
generation, and authorization in its write transaction. A successful response
contains the run ID and outcome. The same signed envelope and manifest key
version replay that outcome. A different envelope for that run conflicts.
The archive, signed summary, and immutable outcome must agree before the
check contributes to CI status.

The Worker uses the `TIXOLOGY_TICKET_ARCHIVE` bucket,
`TIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION`, and the encryption and naming keys
for that version. The native HTTP host defaults to 503 for new receipts.
For local qualification, set `TIXOLOGY_LOCAL_CI_ARCHIVE_DIR` to an absolute,
private 0700 directory separate from the SQLite database and use loopback.
See [offline qualification](../../.devcontainer/tix-ci/README.md#qualify-the-whole-path). Run the Worker qualification
with `PYTHONDONTWRITEBYTECODE=1 uv run --no-project qa/ticket_ci_receipts.py`.

## Completion and reruns

Once a ticket has a profiled CI request, completion requires a passing request
for its current acknowledged work revision. Ordinary completion and workflow
closeout check the same condition before closing the ticket. Submitting a
legacy plan after a profiled request leaves the requirement in place. Tickets
that have never had a profiled request retain their existing completion rules.

A project operator can permanently supersede the latest profiled request with
signed `POST /projects/{project}/tasks/{ticket}/ci/requests/{request}/supersede`
and an empty JSON object `{}`. Supersession records a durable `superseded_at`
timestamp and atomically cancels every queued, leased, or running attempt that
has no receipt. Replays return the original `superseded_at`, including after a
newer request exists. Late claims, running transitions, log appends, receipts,
reruns, and manual attempts return 409. Exact replays of superseded attempt
creation or transition writes also return 409. A ticket cannot complete until a
newer request passes.

A project operator can authorize another attempt of a failed check with
signed `POST /projects/{project}/tasks/{ticket}/ci/requests/{request}/reruns`
and the failed `run_id`. The run must be the latest verified failure for
that check on the current request. The listener receives a fresh run ID
through the usual pull and claim flow. The three-attempt limit also applies
to operator-authorized reruns.

## Host-side PR review launch

The host supervisor invokes `tixology_agentd::ci_review::run` with the
already reserved listener assignment, approved account and executable pins,
frozen request, exact diff bytes, and preapproved public test evidence for
the same head and tree. Use `render_prompt` before freezing the check to
compute the exact prompt bytes and digest. The credential is retrieved by
the supervisor from the pinned reviewer's native Claude credential custody
and supplied only to the native CLI process.

Use an owned 0700 directory for the durable attempt journal. The live
callback checks the exact persisted listener reservation with
`ci_listener::reservation_is_current` and checks the issuer's authorization
and exact current PR base and head. The callback reports cancellation or
staleness immediately. The launcher keeps an attempt marker and a run
marker so retries require a new attempt number and run ID, even after a
host restart.

Claude runs in restricted mode, using an empty settings source list, a
strict empty MCP configuration, a private home, and a private empty working
directory. Use a trusted host and reviewer account whose administrator-managed
settings do not install hooks or plugins. Restricted mode preserves native
OAuth authentication and still honors administrator-managed settings.
The launcher accepts only its pinned, tool-free native initialization,
and ignores rate-limit and API retry progress for that session. Only the rendered prompt, including the diff data
and public test evidence, goes on stdin. The launcher emits the verified
native model and the bounded public decision to the supervisor after
checking the session and terminal result. The supervisor controls archive
and receipt publication. Antigravity stays unavailable until its effective
Neon model can be independently verified from the native run.

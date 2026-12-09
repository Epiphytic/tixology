# Native pool supervisor status timeouts

## Incident on 2026-12-08

The investigation records signed status calls that exceeded 12 seconds before
the recovery supervisors stopped. The affected tix were Stack, dashboard
qualification, and W2a. Between 02:10:46 and 02:10:49 UTC, the guardian recorded
`outside_expected_live_generation` with signed status `open` for each tix.
The last native receipts before the loss required review. The incident intake
records stopped hosts, clean retained worktrees, and no prepared completion
or pending delivery.

The recovery supervisor has direct signed status calls outside its held-lease retry loop. A timeout in a direct call can exit the supervisor before it checks the lease again. The timeout does not establish the server state. The available incident evidence does not identify the cause of the slow response or prove which status call timed out in each process.

The guardian log records operator launches at 02:46:39–02:46:40 UTC. The following signed DEV status reads on December 8 confirm the later dispositions. Use the signed comments for authority on each tix.

| Tix | Guardian record (UTC) | Later signed disposition |
| --- | --- | --- |
| `workflow-reviewed-stack-integration` | 02:10:46.654, supervisor 73792 | `claimed` under a later generation. Sequences 805 and 815 authorize an exact hold for that claim. Sequence 838 records independent evidence review and preserves the prior service decision. |
| `agent-activity-dashboard-qualification` | 02:10:48.213, supervisor 96298 | `held`. Sequence 822 authorizes that hold and identifies the remaining collector reconnect and cross-task checks. |
| `workflow-handoffs-2a` | 02:10:48.755, supervisor 51532 | `claimed` under a later generation. Sequence 856 records the independent deferral of readiness 654 and directs the coordinator to preserve the existing claimant and prototype. |

The incident record is [pool-supervisor-timeout-reopened-20261208](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns). To check a disposition, run `tix status TIX_ID` with the tix ID in the table. Use `tix comments TIX_ID --after SEQUENCE` with a cursor before the cited sequence to read the signed record. A later status can differ from this investigation snapshot.

[Sequence 947](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=946) records the signed status snapshot.
[Sequence 948](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=947) identifies the documentation candidate and its checks.
In the 22:02:48 UTC readback, the coordinator confirmed that Stack still held
generation `25e5fdd3` and W2a still held generation `410b8725`. Dashboard
qualification was still held. The 22:00 UTC host snapshot showed no builders
for slots 1 and 2. Direct process inspection was restricted at the later
check. See [sequence 953](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=952).

At 22:04 UTC, the coordinator recorded the completion of the readback child
and the dispatch of the next eligible tix. The supervisor incident remained
`awaiting_review`. See
[pool sequence 959](https://tix.dev.epiphytic.org/projects/tixology/tasks/native-build-pool/turns?after=958).

## Proposed change for independent approval

Apply bounded retries to signed status reads in the exact-claim recovery supervisor.
Cover the initial read, the validation after claim resume, the read after outbox
settlement, and the held-lease poll. Calculate the retry limit from the known
lease expiry and the time necessary for the next operation. Keep the initial
read to one attempt if the runtime has no trusted lease deadline.

Use a monotonic clock for the retry budget. Keep the 12-second timeout per call. Permit at most three attempts with up to five seconds between attempts. Start an attempt only if the remaining budget can contain the call and the required operation margin. Recheck the margin after the response. Retry a timeout of the read only. Stop on a signed response that fails the applicable state or identity checks.

Use the existing signer, tix, claim, generation, worktree, and outbox checks
before each existing transition. Keep the terminal and detached receipt checks.
Use the existing receipt rules for writes. Record the failed read if the read
budget expires. Keep the worktree and outbox available for the coordinator.
Use the existing authorization rules for new claims and review decisions.

## Verification for the runtime change

The pool runtime is outside this repository. Its isolated `guardian-fixture.py` has a held-lease status timeout case. It also checks that a guardian read timeout leaves state unchanged and that an unsettled outbox prevents fresh admission.

Sequence 948 records nine passes in the existing isolated guardian fixture.
The installed CLI did not support `trace recovery-report`. The
`trace inspect` command reported that trace collection was disabled. The
runtime proposal still requires authorized source scope, regression tests,
and independent approval.

Add deterministic cases to the runtime fixture after approval. Inject a timeout
before the first successful exact status read. Verify that the supervisor stops
at its attempt limit. Verify that it also stops at its lease deadline. Return
signed open, wrong owner, wrong generation, expired lease, and terminal responses
after a timeout. Check each existing state rule. Verify that a changed worktree
prevents the next host from starting where the current rules require it. Repeat
the check with an unsettled outbox. Count launches and writes after replay.
Verify that a timeout in a write does not enter the status retry loop. Verify
the authorized handoff on dev with a fresh host. Check the signed receipt
before closing the incident.

## Read capacity on a held native claim

Install the capture and recovery sources on a registered pool that already has
its original wrapper, guardian lock and expired-reassignment helper. Stop the
guardian through its normal keeper and verify its process identity and exit.
Keep its signer, workers and existing holds running. A recovery supervisor
already holding a claim keeps its loaded code until that claim resolves.
The next recovery supervisor starts with the installed code. Choose a fresh backup path outside the pool in a private directory.

```sh
python3 -B deploy/native-pool/install-provider-capacity.py "$pool" "$backup"
```

Restart the guardian through the same keeper and check its registration. The
next ordinary wrapper launch records its session for the guardian. To retry an
interrupted upgrade, repeat the command using the same backup and release.
To restore the original source bytes and modes, repeat the quiescence procedure
and run the following before restarting the guardian.

```sh
python3 -B deploy/native-pool/install-provider-capacity.py "$pool" "$backup" --restore
```

A wrapper already starting during restoration still transfers control to the
registered host if restoration has removed the capture helper. The installer
holds the guardian lock across the change and preserves all slot state. If a subsequent operator changed a target, reconcile that change against
the backup before restoring. The registered source qualification exercises the
public installer, normal wrapper launch, retry and restoration.

```sh
python3 -B qa/test_native_pool_provider_install.py "$operator_source"
```

The provider capacity patch adds a read to the recovery supervisor's hold
loop. The registered Codex wrapper records the output file and byte offset
before it starts the host. After a failed exit, the guardian reads only the
bounded output from that launch. It matches the launch and exit process IDs,
the original binding, the session, and the adjacent provider error and
terminal failure events. The guardian parks a confirmed denial before a retry.
The recovery supervisor continues to renew the lease.

The guardian writes the private slot record `provider-capacity.json` with
schema `1`, reason `usage_limit_reached`, and profile
`registered-codex-nonproject`. It stores verification metadata. It does not
store event messages. The operator supplies the account hash in the private
slot file `provider-capacity-profile.json`. Without an account hash or
matching signed intake, the supervisor keeps the claim on hold.

| Fields | Values |
| --- | --- |
| `ticket`, `claim`, `generation`, `owner` | Exact retained tix and signer from signed status and the original binding. |
| `head`, `scope_digest`, `context_sha256` | Original Git head, signed intake scope digest, and SHA-256 of the retained context file. |
| `binary`, `home` | Absolute canonical paths for the registered Codex binary and home. |
| `binary_sha256`, `config_sha256`, `launcher_sha256`, `wrapper_sha256` | SHA-256 of the binary, the home's `config.toml`, the registered `launch.py`, and `bin/codex`. |
| `account_sha256` | SHA-256 of the provider account ID as UTF-8 bytes. |

Use the account profile only with a reviewed launcher that uses the same
non-project provider configuration for the host and the account read.
Keep the original denial evidence with the retained claim. A changed launcher, home configuration, checkout,
intake, process group, or signed claim prevents automatic resumption.

The app server receives `initialize`, `initialized`, and
`account/rateLimits/read`. The recovery supervisor requires
`ordinaryUsageAllowed: true`, a matching `accountId`, and consistent current
Codex limits. A timeout, a missing permission, exhausted capacity, or an
ambiguous response keeps the claim on hold. The probe starts no inference
turn. Refer to the [app-server capacity response schema](https://github.com/openai/codex/blob/main/codex-rs/app-server-protocol/schema/typescript/v2/GetAccountRateLimitsResponse.ts).

The probe has a 12-second response limit. The supervisor waits at least five
minutes between probes. It records each probe and each automatic launch
attempt in `provider-capacity.sqlite3`. Keep this database during upgrade and
rollback. The recorded attempt prevents another automatic launch on the same
claim generation. When the host exits, the supervisor reads signed status
again before it renews the lease. The host can renew its lease while it runs,
so the deadline from before launch is stale. To start a successor after
completion, the supervisor verifies signed completion for the same owner and
generation. It also checks the activity and turn queues. The original
operator resume marker remains available.

Run the same offline fixture from the repository root on Ubuntu and macOS.
Set `operator_source` to the approved registered snapshot directory with its
`SHA256SUMS` file and sanitized incident shapes. The legacy snapshot exercises
the recovery patch without the registered wrapper fixture.

```sh
python3 -B qa/test_native_pool_provider_capacity.py "$operator_source" --baseline CapacityRecovery.test_registered_wrapper_produces_a_denial_before_retry CapacityRecovery.test_guardian_parks_a_confirmed_denial_before_retry CapacityRecovery.test_supervisor_parks_then_resumes_exact_claim_once
python3 -B qa/test_native_pool_provider_capacity.py "$operator_source"
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
```

The baseline checks must fail. The original guardian selects a retry path for
a confirmed denial. The original supervisor stays on hold after capacity
returns. The patched fixture must pass. It uses private source
copies, a simulated signed lease and a local app-server fixture. It verifies
patch application, rollback and reapplication. It verifies hold and completion
after a host runs past its original lease deadline.

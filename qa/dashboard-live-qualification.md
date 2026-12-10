# Dashboard and Codex startup qualification

Use this procedure for `dashboard-command-history-qualification` and
`b2-codex-startup-receipt-missing`. The procedure uses merged PR #209,
`4e1172eab2eb8df560ec99c9819a328816bed795`. Keep the two milestone tix open
until the operator reviews the live evidence.

## Stage the procedure

Print the loopback plan.

```sh
python3 -B qa/dashboard_live_qualification.py --plan
```

Run the staged tests. The tests use disposable Git repositories, a local
SQLite outbox, and an in-memory signer and service. They check the signed
request routes, the active grants, the journal revision, Stop replay, and
the completion record for the exact work revision and claim generation.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s qa -p test_dashboard_live_qualification.py
```

Build the native service and CLI from the current checkout. Run the signed
fixture with those binaries. The fixture uses a loopback service and public
test keys. It checks queue and claim denial for a second eligible signer.
It checks runtime context against an existing sibling with an independent
claim. It discards one committed handoff receipt and checks exact replay.
It reads the final task, grant, lease, and completion records from SQLite.

```sh
python3 -B qa/dashboard_assigned_fixtures.py --cli "$fixture_tix" --native "$fixture_native"
```

Run the existing #209 matrix when local services are authorized. The command
uses the pinned local build and starts disposable SQLite, a loopback relay,
a synthetic Responses provider, and Chrome with a temporary profile. The
relay closes the connection after SQLite commits the command batch. The test
compares the replay receipt and the command IDs with the committed values.

```sh
python3 -B qa/dashboard_live_qualification.py
```

## Prepare Dev authority

Use only `https://tix.dev.epiphytic.org`, project `tixology`. Select an
existing parent tix reserved for fixtures. Confirm its path in a signed read.
Confirm that the two milestone tix are outside that subtree. The runner
requires signed access denials for both milestone tix with the operator
profile. It also requires a signed read of the fixture parent with that
profile.

Use the operator's native Nostr profile and its reviewed delegable grant on
that parent path. Check the parent grant branch in its reviewed receipt.
The operator needs read and write access for the child nodes. The parent
grant must permit delegation of `read` and `claim` for the two child paths.
Confirm the grant can issue grants that expire in 30 minutes. Confirm
authority to revoke those same grants. Use the reviewed parent grant receipt
to verify non-root ancestry before the run. The runner checks the leaf grant
ancestry in each signed handoff receipt before it starts a worker.

Select a new run ID of 6 to 24 lowercase letters and digits. Set
`run_id`, `fixture_parent`, `fixture_parent_grant`, `operator_profile`,
`reviewed_tix`, and `private_journal` before use. Put the journal in a
private directory owned by the operator. Use a new path for each run.
Put the journal and its lock file outside the checkout.
Clear inherited Git overrides. Use a clean checkout at the committed runner
revision. This revision must contain merged PR #209. The runner records the
full checkout revision in the journal and extracts the plugin from the
fixed merge revision of #209.
Use a reviewed CLI that reports `bound-claim-next-v1` in
`tix claim-next --capabilities`.

Provide two fresh native signing profiles. Name them
`qa-dash-${run_id}-worker` and `qa-dash-${run_id}-reader`. Use separate
keys with no previous grants or leases. Preserve the current account
configuration. Do not copy profiles, plugin trust, or native slot data.
The runner opens the profiles with `session run --no-prompt` from the
enrolled checkout on macOS. It uses the normal account home and native
configuration and data paths. It uses a private XDG state directory and
a private Codex home. Codex runs in a disposable checkout. It receives the
synthetic provider URL and the hook definitions from #209 as command options.

Confirm that Dev has quota for two child nodes, three grants, two claims,
two completions, the command and Stop updates, the signed read and replay
requests, and three grant revocations. A rejected request stops the run.
Review the journal before you retry.

```sh
python3 -B qa/dashboard_live_qualification.py --dev --plan \
  --parent "$fixture_parent" --parent-grant "$fixture_parent_grant" \
  --run-id "$run_id"
```

## Run the signed Dev subset

The operator runs this command after review.

```sh
python3 -B qa/dashboard_live_qualification.py --dev \
  --parent "$fixture_parent" --parent-grant "$fixture_parent_grant" \
  --run-id "$run_id" --operator-profile "$operator_profile" \
  --cli "$reviewed_tix" --journal "$private_journal"
```

The runner starts each child from files archived at its recorded Git revision.
The runner uses `tix handoff -` to send a signed request to the project-relative
route `POST /tasks/handoff`. Each request creates one direct child, assigns it
to the worker, and delegates one leaf grant in the same transaction.
The request requires write authority and scoped delegation on the parent.
The runner uses the parent without a parent lease.

The runner completes each fixture and revokes its leaf grant before it
creates the next fixture. It checks that the broker queue contains only the
current fixture before it makes a claim. The same public key claims both
fixtures with different generations. The signed claim enrollment and bound
runtime context must match the exact fixture. During the second worker
stage, the operator first reads the completed first fixture. The worker's
signed requests for that fixture's history, latest command, enriched
status, turn updates, context, and intake must return HTTP 403 or 404.

The first fixture runs the enabled,
disabled, and kill cases. The second fixture runs a separate Codex process
with one command. The localhost provider checks the assignment marker on
initial intake. Successful launches require the startup marker and the exact
session receipt. Their signed informational Stop handoffs must match the
claim. Before replay, the runner confirms the signed Stop effect and the
current claim enrollment. If the hook has a pending update with that
committed effect, the runner retries the exact update in the same broker
session. Two signed replays must return the same receipt and leave the turn
history unchanged. The final signed claim reads must confirm the same
claim and generation. The worker then runs `tix complete TICKET --revision REVISION`
with the bound lease. The runner requires a signed completion record for
that revision, generation, and worker before it starts the next fixture.

A separate reader checks the first fixture after both worker runs. Signed
reads must show the same history and latest command. The operator first
reads the second fixture. The reader's requests for the second fixture must
return HTTP 403 or 404. The journal contains the command records and signed
Stop receipts.

## Verify grant retirement

The runner revokes the current grant when its stage ends. It records the
signed revocation receipt and checks that the former recipient cannot read
the tix. The operator records the signed status of each exact fixture in
`disposition`. On success, both fixture nodes remain in the completed state.
The runner changes only the planned fixture nodes and grants.

Use the same arguments and add `--cleanup` after an interruption. Use the
same journal. First make sure the original process has stopped. Use a clean
checkout at the exact runner revision in that journal. Cleanup checks that
revision before it starts a signing session. It also checks the target,
parent, public keys, and exact request definitions. For an uncertain
handoff, it sends the same JSON bytes with the same idempotency key. It
checks the returned child and grant against the plan before it revokes the
grant. Exact replay can create the assigned child if the original request
did not reach Dev. It can also issue the intended reader grant on exact
replay of an uncertain reader grant request.

Inspect `handoffs`, `grants`, and `disposition` in the journal. If an
interrupted worker has no witnessed completion, cleanup revokes the exact
grant and records the signed task status. An `open` status means the fixture
remains assigned to the worker. The runner preserves that status and its
receipts for review. Normal completion requires the current lease token and
the service's existing review and workflow checks. Reconcile a receipt
mismatch, a missing runner revision, or an expired request before you retry.
Preserve the journal and its lock file until the evidence review is complete.

## Pending Dev checks

The tested Chrome adapter in #209 uses loopback and a synthetic key. The
standalone dashboard requires an independently provisioned task-read
identity with matching native lifecycle metadata, or a dedicated OIDC
reader. The Dev runner checks the signed read projections. It does not start
Chrome or open the normal browser profile on Dev.

The loopback relay uses its own advertised signing origin. The reviewed
Dev client has no equivalent fixture-scoped fault control after commit.
The Dev runner replays committed actions and Stop updates. A real
post-commit disconnect on Dev still needs an authorized fixture-scoped
transport control that retains the exact Dev signing origin.

The Stop handoff records startup evidence without changing the tix state.
A managed worker or detached-review handoff still needs its own authorized
test and independent reviewer. Keep those results separate from the
attached launcher evidence.

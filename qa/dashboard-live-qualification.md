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

## Qualify the standalone dashboard on loopback

Use Node.js 22 or later and Chrome. Build both binaries from this checkout.
Use a disposable Cargo target directory. Set `TIX_QA_STANDALONE_TEST` to
the executable path printed by Cargo. Set `TIX_QA_STANDALONE_NATIVE` to
the native service executable path. Export both variables before the Python
command.

```sh
cargo build --locked --manifest-path crates/native/Cargo.toml --bin tixology-native
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology --no-run
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s qa -p test_dashboard_standalone.py
```

Set `TIX_QA_STANDALONE_RECEIPT` to the completed #220 fixture receipt to
use its exact command projections on loopback. The test uses a temporary
signing key store in the CLI test executable and a disposable native
project. It provisions a read-only subagent and checks its lifecycle
record. It starts the real dashboard command twice, once for each completed
tix. It checks the latest command, the ordered history, and access denial
between the two dashboard roots. It checks the signed read denials after
revocation. It removes the temporary signing key store and browser profiles.

## Use the completed Dev receipt

Use the receipt named `fixture.json` from the completed #220 Dev run.
Check the receipt locally before the operator requests access.

```sh
python3 -B qa/dashboard_standalone.py --receipt "$fixture_receipt"
```

The check must report five command records for the first tix and one for
the second. Use the two completed paths from `disposition`. Use the
existing tix and command records.

The following steps are for an operator with separate Dev authorization.
Use one reviewed CLI build at one absolute path for the full procedure.
Use an isolated credential store and a private state directory. On macOS
use a disposable VM or guest account. Preserve the primary account's
Keychain settings. Create a fresh provisioning profile with that CLI.
Use the same CLI to create and open the subagent key. Keep the CLI binary,
credential store selection, and `XDG_STATE_HOME` fixed for both commands.
Keep the keys in the native credential store.

Have the authorized issuer give the provisioning public key a short-lived
delegable grant for action `read` on each of the two exact task paths. Check
the target, recipient, scope, and expiry in both signed grant receipts.
Set `first_branch` and `second_branch` to those paths. Set
`provisioner_profile` to the fresh provisioning profile. Set
`reader_operation` to a new operation ID. Set `reader_identity` to a new
file path in a private directory.

```sh
"$reviewed_tix" --origin https://tix.dev.epiphytic.org --project tixology \
  --profile "$provisioner_profile" subagent new --operation "$reader_operation" \
  --nogrants --grant "read:$first_branch" --grant "read:$second_branch" \
  --identity-out "$reader_identity"
```

Save the provisioning receipt in the private directory. Check that it
has no task and has two nondelegable task-read grants to the new public key.
Check both parent grant IDs and the inherited expiry. Keep the operation ID
for reconciliation if the response is lost. Verify a signed read of each
fixture and a signed read denial outside the two scopes with
`--identity-file "$reader_identity"`. Use the CLI outside a broker session.
Attach the operator shell to the reader profile to retain the reader
until the read denials after revocation. Use the profile name from the
identity file.

```sh
"$reviewed_tix" --profile "$reader_profile" credentials attach --pid "$$"
```

```sh
python3 -B qa/dashboard_standalone.py --receipt "$fixture_receipt" \
  --cli "$reviewed_tix" --viewer-identity "$reader_identity"
```

The harness sends the launch URL to disposable headless Chrome through a
private pipe. Save only the command counts, denied HTTP status, and timings.
Revoke the reader after success or failure with the provisioning profile
and the public key in the provisioning receipt.

```sh
"$reviewed_tix" --origin https://tix.dev.epiphytic.org --project tixology \
  --profile "$provisioner_profile" subagent revoke "$reader_public_key"
```

Check the signed revocation receipt. On the first revocation, expect two
revoked grants for the exact reader key. Verify signed read denials for both
tix with the reader. Have the issuer revoke the two provisioning grants.
Preserve the reviewed public receipts. Exit the attached shell. Remove the
disposable environment after all dashboard and Chrome processes stop.

## Other pending Dev checks

The loopback relay uses its own advertised signing origin. The reviewed
Dev client has no equivalent fixture-scoped fault control after commit.
The Dev runner replays committed actions and Stop updates. A real
post-commit disconnect on Dev still needs an authorized fixture-scoped
transport control that retains the exact Dev signing origin.

The Stop handoff records startup evidence without changing the tix state.
A managed worker or detached-review handoff still needs its own authorized
test and independent reviewer. Keep those results separate from the
attached launcher evidence.

## Run the scoped loss test in a disposable Linux VM

Use `qa/b2_dashboard_driver.py --dev` with a reviewed scope and digest.
Use a clean guest checkout. Do not mount host files or forward SSH agents.
Use a fresh private directory immediately under `/tmp` for `XDG_RUNTIME_DIR`.
Use its private `home` subdirectory for `HOME`. Set both modes to 0700.
Start a private session bus with only `--address=unix:path=$XDG_RUNTIME_DIR/bus`.
Keep the namespace free of abstract sockets throughout the run. The
driver rejects them during preflight because mount masks cannot hide them.
Start an empty Secret Service there. Create four new profiles in that store.
Use short-lived grants only for the fixture branch. Keep the CLI and
fault CLI paths and SHA-256 values fixed. Verify grant retirement before
you destroy the guest.

Use a network namespace with only the loopback device. Map
`tix.dev.epiphytic.org` to `127.0.0.2` in that namespace. Provide an
administrator-controlled TCP relay from that address on port 443 to
the same Dev host and port outside the namespace. Keep TLS intact.
Do not expose a proxy with a selectable destination. Check the endpoint
and the namespace before you set `TIX_QA_LINUX_VM=1` and
`TIX_QA_PRIVATE_SESSION=1`. Keep the relay socket outside worker access.
Use a fresh VM for each independent trust domain. Network namespaces
do not restrict all hypervisor sockets. Disable host services reachable
over VM sockets before testing. Use a guest account with no privileges
outside the fixture. The driver runs trusted synthetic commands only.

Install Bubblewrap at `/usr/bin/bwrap`. After the worker broker starts,
the driver masks /run, the bus and native home in a private mount namespace.
It also gives the worker a private process list. Verify the mount and
credential isolation before a live run. Use only the synthetic provider.
The driver checks the exact origin, reviewed profiles, paths, grants,
binary digests and terminal plan. Preserve the journal on a failure.
Do not reuse a child or replace a journal to bypass a recovery check.

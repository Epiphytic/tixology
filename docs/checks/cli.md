# CI commands

Use the enrolled project's credentials. Submit a request for the current
ticket revision. Supply the approved plan digest and the check IDs in their
required order.

```sh
tix ci request TICKET --revision REVISION --plan-sha256 SHA256 --check FIRST --check SECOND
tix ci list TICKET --all
tix ci list TICKET REQUEST --all
tix ci watch TICKET REQUEST
tix ci queue
```

Use `--after` to continue a list with its next cursor. Use `--all` to read all
pages. The request state is `superseded` when the request stops matching the
current open ticket or after an operator records a permanent supersession
(`superseded_at` in dispatch status).

```sh
tix ci inspect TICKET REQUEST
tix ci inspect TICKET REQUEST RUN
tix ci export TICKET REQUEST RUN > receipt.json
tix ci verify TICKET REQUEST RUN --trust trusted-assignment.json
tix ci logs TICKET REQUEST RUN --raw > run.log
```

The exported JSON contains the signed DSSE envelope. The verifier checks the
signature and request binding against a trusted assignment record. Obtain that
record independently of the receipt. It contains `check_id`, `request_sha256`,
`attempt`, `listener_key` (lowercase x-only hex), `generation`, `image`,
`devcontainer`, `issued_at_ms`, `expires_at_ms`, `admitted_at_ms`,
`independent_reviewer`, and `error_tail_limit`. Times use Unix milliseconds.

The server verifies archived bytes before it sends them. The log command
reads all available pages in order, including any verified partial archive.
Without `--raw`, it emits JSON records with positions, stream names, and
base64 data.

An authorized operator can use `tix ci queue` to read sanitized project CI
queue depth, active leases, unconfirmed cancellations, listener freshness,
oldest known wait, unknown wait counts, and capacity limits per listener and
platform.

An authorized operator can use `tix ci supersede TICKET REQUEST` to
permanently supersede the latest profiled request and atomically cancel its
unfinished attempts. An authorized operator can use
`tix ci cancel TICKET REQUEST RUN` to cancel the selected generation, or
`tix ci rerun TICKET REQUEST RUN` to authorize another attempt after a verified
failure. Reusing the same request digest cannot revive a superseded request.

## Merge a profiled ticket

Deploy the server with the merge-policy route before updating the CLI.
The CLI checks that route for every new merge, including unprofiled tickets.
If the server lacks the route, the CLI refuses to merge.

The workflow integration merge command checks the latest ticket request
again before it journals a new attempt. Once a ticket has a profiled request,
a later request without an execution profile cannot remove the requirement.
Run the normal preflight and the subsequent merge with the same
`--ci-trust /absolute/path/to/approval.json`. Use an operator-owned 0600
file outside the checkout. An unprofiled ticket does not use that argument.

The file has `plan_sha256`, `policy_sha256` and `runs`. Key the runs
object by current required run IDs. Each value is the independent assignment
record described above. Use the operator's signed enrollment and assignment
records and observed admission time. Never populate these pins from the
candidate receipt. A past execution lease must cover the admission time.
The complete authenticated archive must still be readable at merge.

All required checks must pass. The plan must include a required, independently
approved review of the exact repository, PR number, base, head, tree and
Git diff. The current launcher supports pinned numeric Claude Opus model
versions. Neon aliases cannot authorize a merge until the native harness
can prove an exact model identity. A moved branch, replaced request, missing
page or changed trust record requires a new preflight. The provider still
enforces branch protection and the expected head on the conditional PUT.
The client cannot atomically freeze a remote base between inspection and PUT.

For the offline regression, build the CLI with the workflow-role-preview
feature and run `qa/workflow_conditional_merge.py` with the Worker scenario
`ci-after-preflight` to build the preview Worker. Then run
`uv run --no-project qa/ci_merge_gate.py` from the same unchanged checkout.
It uses disposable identities, a local archive and a simulated provider.

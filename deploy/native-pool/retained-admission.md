# Retained structured review

Use this procedure for one retained claim with a signed structured readiness turn. The coordinator authorizes the task, source, and pull request. The original owner keeps the claim and checkout.

Install the [reviewer registration upgrade](reviewer-registration.md) first. For a five-builder pool, install the builder roster before you install retained admission. If you use detached review, install the detached reviewer before you install retained admission. If retained admission is already installed, restore its source backup before you install the builder roster or detached reviewer. Then install retained admission again. Use a service revision that supports the signed `claim-enrollment` read. Stop the routing, implementation review, and operations roles with their existing supervisors. Set `pool` to the native pool state directory. Set `backup` to a new private directory for the source backup.

```sh
python3 deploy/native-pool/install-retained-admission.py "$pool" "$backup"
```

For a retained package with bytecode from another CPython version, configure a trusted interpreter in each scoped launcher. For example, set `TIXOLOGY_RETAINED_PYTHON_313` to the absolute path of the trusted CPython 3.13 executable for caches with tag `cpython-313`. Use the interpreter that can reproduce the original cache format. The verifier compiles the reviewed source in isolation and compares the complete cache bytes. It does not run the compiled code or change the installed package.

Start the three roles with their existing scoped launchers. Set `baseline` to the reviewed source baseline. Set `observer_rev` to the reviewed PR 143 revision. Run the qualification with a private copy of the operator sources.

```sh
NATIVE_POOL_ADMISSION_POOL="$baseline" NATIVE_POOL_OBSERVER_REV="$observer_rev" \
  python3 qa/test_native_pool_retained_admission.py
python3 qa/test_native_pool_routing.py
```

## Authorize one task

Get the original signed readiness and the current signed task status. Verify the retained enrollment and the recorded session evidence with the original owner. Verify the source against the reviewed source list. Verify the pull request in `Epiphytic/tixology`.

Create the coordinator policy directory `review/project-routing/retained-admissions` with mode `0700` under the pool. In that directory, install one regular JSON file named `TASK_ID.json` with mode `0600`. Use atomic replacement to install the file. Set these fields.

| Field | Value |
| --- | --- |
| `path` | Exact task path |
| `sequence` | Sequence of the signed readiness turn |
| `ready` | The exact `task_id`, `owner`, `claim_id`, `generation`, `revision`, `artifact_head`, and `turn_id` values |
| `pr`, `branch` | Exact pull request number and source branch |
| `source` | Reviewed runtime source SHA |
| `provenance`, `provenance_sha256` | Canonical path and SHA-256 of the approved managed runtime evidence |
| `enrollment`, `enrollment_sha256` | Canonical path and SHA-256 of the approved scoped source enrollment receipt envelope |

The runtime evidence identifies the original binding, session, intake digest, and reviewed hook files. Keep this evidence in the existing private custody location. The enrollment envelope contains the task grant in its `receipt` field. Set `coordinator` to the routing issuer's public key.

Use the exact task leaf as the source grant branch. For an approved historical ancestor grant, set `enrollment_branch` to the grant branch. Add the tix ID to the private `review/project-routing/retained-source-ancestors.json` policy. Set its value to the exact `branch`, `grant` ID, and tix `path`.

Calculate the SHA-256 of the approval file. Set `digest` to the result. The coordinator uses its signed identity to post this complete comment on the retained tix.

```text
RETAINED REVIEW ADMISSION DIGEST approved
```

Replace `DIGEST` with the exact SHA-256. For an ancestor grant, the original claimant records a decision from the live bound signing session. Set `digest` to the same SHA-256. Set `sequence` to the signed readiness turn sequence. Set `decision` to `confirmed`.

```sh
turn_id="retained-enrollment:$(uuidgen)"
```

Send the enrollment decision.

```sh
jq --arg digest "$digest" --arg sequence "$sequence" --arg decision "$decision" --arg turn_id "$turn_id" '
  {project, ticket, claim, generation, origin, signer}
  | .turn_id = $turn_id
  | .comment = "RETAINED REVIEW ENROLLMENT \($digest) \(.generation) \($sequence) \($decision)"
' "$TIXOLOGY_TURN_BINDING" | tix turn-update --stdin
```

Keep the same turn ID and input if you retry a decision. Use a new turn ID to withdraw the confirmation. Set `decision` to `withdrawn` for the withdrawal. Use `tix comments TASK_ID --after "$sequence"` to check the signed turn and its sequence. Use `next_cursor` as the next `--after` value if the response has more pages. The latest decision for the original claim and readiness turn controls the confirmation. The coordinator withdraws approval with a comment that replaces `approved` with `withdrawn`.

The listener checks signed status, the readiness turn, the readiness readback, and the exact pull request. It compares the original grant receipt with a signed read of the exact live claim enrollment. It checks that the task is an exact leaf. It uses the existing generation grants for independent reviewer and operations roles. Each grant uses the exact task path. Each role reads the admitted readiness with its own identity. Review and settlement check the admission again.

Check the routing and review logs for the exact task and generation. Verify any disposition with a signed readiness read. If the request changes, reconcile the existing grant receipts before subsequent admission. A different request cannot reuse the generation's saved route.

## Restore the source baseline

Withdraw the approval. Wait for the routing role to retire the generation grants. Verify the signed retirement receipts. Stop the three roles with their scoped supervisors. Restore the admission sources before you restore the builder roster, detached reviewer, registration, or exact artifact review sources.

Set `rollback_backup` to a new private backup path. Restore the saved source baseline.

```sh
python3 deploy/native-pool/install-retained-admission.py "$pool" "$rollback_backup" --restore "$backup"
```

Start the three roles with their existing supervisors. Check the original claim and its signed readiness.

# Writable reviewed merge recovery

The merge-recovery preview package has digest
`5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca`
and version `0.6.0-merge-recovery-preview`. Its integration transition requires
`verifiedTaskReplayedIntegration`. Preview builds explicitly enable the digest
with `TIXOLOGY_LIFECYCLE_MERGE_RECOVERY` and the existing working-role qualification
settings. Package admission, project activation where managed, and pinning use
the existing scope and qualification checks.

After a provider reports a merge, an authorized integrator can produce proof
from the exact approved pull request and local Git objects.

```sh
tix workflow integration inspect "$TASK" --attempt 1 \
  --grant "$INTEGRATOR_GRANT" --pr "$PR" \
  --authorization-event "$AUTHORIZATION" --repo "$LOCAL_OBJECTS" \
  --replay-method rebase
```

Choose `two-parent`, `squash` or `rebase` explicitly. A two-parent replay
requires the exact second parent and a clean recreation of the merge against
the observed target parent. The squash proof uses the reviewed base and
matching reviewed tree. A rebase proof replays a linear sequence of at most
64 reviewed commits, each against the corresponding rewritten parent. It
requires an exact tree match at every step, a target parent descended from the
approved base, and a provider result reachable from the pinned target. Conflicts,
discarded commits, rewritten trees with extra changes, and non-linear rebases
require investigation. The proof identifies reproducible Git content and
ancestry. Author, committer and message metadata are outside that comparison. The provider APIs used by inspect do not independently identify the
UI merge option.

For a verified result, inspect emits `proof` in the signed integration endpoint
format. Submit it through the existing integration route with the current
`workflow_digest`, `expected_revision`, `expected_sequence`, `authorization_event_id`,
`approval_digest`, `lease_event_id`, `lease_generation`, `grant_id`, and a stable
`idempotency_key`. The server checks the signed principal, authorization,
current live lease, approved base and head, pinned repository and target,
proof method and timestamp. The local verifier checks the actual Git objects.
Keep the original operation key and body for receipt replay. Verified integration
enters closeout-ready. An independent authorized integrator signs final closeout.

The working integrator's signed
`POST /tasks/{id}/workflow/attempts/1/integration-investigations` records an
unverified merge, wrong target, or ambiguous result against the exact revision,
next sequence and authorization. Send the scoped grant, idempotency key,
`reason` (`unverified_merge`, `wrong_target` or `ambiguous_merge`) and SHA-256
of the retained evidence as `evidence_digest`. The existing scoped integration
context shows the investigation. Project administrators can inspect the
bounded `GET /workflow/integration-investigations` queue and follow its `next`
cursor with `?after=EVENT`. A successful integration applies the proof and
resolves its investigation in the same database transaction. Superseded
authorizations lose queue eligibility and retain their historical records.
Loss of authority leaves the investigation in the queue for reassignment.
Existing holder-expiry and independent resume routes can retain a verified
merge observation for a successor.

## Verification boundaries

Run `qa/workflow_merge_recovery.py` on disposable preview builds with the exact
package qualification enabled. The fixture creates Git histories for an
advanced-base two-parent merge and a two-commit rebase, produces proofs through
the real CLI and a local GitHub API fixture, and runs signed recovery and closeout
on SQLite and workerd.

The original Git objects from PRs 34, 35 and 40 are checked by the historical
Git fixture added with the reconciliation preview. Their exact artifact patches
exceed the existing 32 KiB artifact cap as well as the 64 KiB signed request
envelope. The writable tests use compact analogues. No original live tix was
changed. Exact historical writable replay requires a separately qualified
bounded artifact transfer and digest-checked reviewer readback. Covered-by
settlement keeps its existing approved phase-child profile boundary.

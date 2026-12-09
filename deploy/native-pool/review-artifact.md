# Native pool implementation review

The listener uses the current signed readiness record to select a commit for a structured submission. It checks the task, claimant, claim ID, generation, revision, and turn ID. The signed comment feed and the readiness record must show the same artifact. A replacement or a disposition stops review of the earlier submission. The listener checks readiness again before it records the result.

The listener can review the exact commit when the default slot checkout contains a different commit. The commit must be the head of one same-repository pull request to `main` in `Epiphytic/tixology`. The source branch must be permitted for the tix. For an open pull request, the pull request ref and source branch ref must identify the submitted commit. For a merged pull request, the pull request ref must identify that commit. The listener uses a temporary detached checkout and records the pull request number in the review receipt. A receipt for a merged pull request has no release title and cannot start standard publication.

A claim without the structured protocol can use a legacy submission for the default slot checkout. The operations service controls publication and disposition.

For a structured claim, an earlier submission can name the slot head in its comment and omit the signed artifact field. If a local receipt matches the submission, the listener records `local_review_reconciled` with the receipt name. If there is no matching receipt, the listener records `local_review_deferred` with reason `signed_artifact_required`. A submission without a native review turn gets reason `native_readiness_required`. These events do not change server readiness or start a review. To continue a deferred review, the claimant must post a new signed submission for the active claim and exact commit.

## Permit source branches

The listener permits the default `fix/native-build-pool/<ticket>` branch for each tix. To permit other branches, write the exact names to `implementation-branches.json` in the reviewer directory. The reviewer must own this file. Give write permission to the owner only. Use the tix ID as the object key.

```json
{
  "workflow-handoffs-2a": ["feat/w2a-lifecycle-selection"]
}
```

Use the approved current branch for the tix. The example shows the branch for incident readiness 1080.

## Verify the listener upgrade

Make a private copy of the four baseline Python sources listed in `preflight-review-artifact.py`. Keep their names. Set `BASELINE_DIR` to the directory that contains the copy. Run the command from the repository root.

```sh
python3 deploy/native-pool/preflight-review-artifact.py "$BASELINE_DIR"
```

The command checks the baseline digests. It applies the patch and copies the helper to a new temporary directory. It tests the original listener, upgrade, and rollback with local Git fixtures and simulated signed responses. It prints the two output digests. It does not start the listener.

After merge and independent review, check the signed comments and current readiness for each open submission in the active slots. Record its tix, claim generation, comment sequence, and any matching local review receipt. For a structured submission that lacks the signed artifact field and has no matching receipt, ask the claimant to post a new signed submission.

Stop the implementation listener. Make a private copy of the four installed sources. Run the preflight on that copy. Keep the copy for rollback.

Set `REVIEW_DIR` to the reviewer directory. Run these commands from the repository root.

```sh
repo=$(pwd)
git -C "$REVIEW_DIR" apply --check "$repo/deploy/native-pool/review-artifact.patch" &&
install -m 0600 "$repo/integrations/native-pool/review_artifact.py" "$REVIEW_DIR/review_artifact.py" &&
git -C "$REVIEW_DIR" apply "$repo/deploy/native-pool/review-artifact.patch" &&
shasum -a 256 "$REVIEW_DIR/implementation.py" "$REVIEW_DIR/review_artifact.py"
```

Compare the two installed digests with the preflight output. Start the implementation listener after the digests agree. Check the listener metrics and receipts against the recorded submissions.

For a canary, use a new coordinator-approved structured submission with a same-repository pull request and a different default slot head. Record the signed turn, the artifact SHA, the pull request number, and the listener receipt. Verify the slot head before and after the review. The operations service continues to apply its own publication and disposition checks.

To restore the prior version, stop the implementation listener. Restore the saved `implementation.py`. Remove the helper added by this upgrade. Remove `implementation-branches.json` if you added it for this upgrade. Keep the existing review receipts and metrics. Start the prior listener. Check the open submissions again.

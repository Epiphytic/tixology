# Native pool implementation review

The listener uses the current signed readiness record to select a commit for a structured submission. It checks the task, claimant, claim ID, generation, revision, and turn ID. The signed comment feed and the readiness record must show the same artifact. A replacement or a disposition stops review of the earlier submission. The listener checks readiness again before it records the result.

The listener can review the exact commit when the default slot checkout contains a different commit. The commit must be the head of one same-repository pull request to `main` in `Epiphytic/tixology`. The source branch must be permitted for the tix. For an open pull request, the pull request ref and source branch ref must identify the submitted commit. For a merged pull request, the pull request ref must identify that commit. The listener uses a temporary detached checkout and records the pull request number in the review receipt. A receipt for a merged pull request has no release title and cannot start standard publication.

Legacy submissions use the default slot checkout. The operations service still controls publication and disposition.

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

The command checks the baseline digests. It applies the patch and copies the helper to a new temporary directory. It runs the synthetic listener suite and prints the two output digests. The command uses local Git fixtures and simulated signed responses. It does not start the listener.

After merge and independent review, use the same baseline for deployment. Save copies of the installed sources. Stop the implementation listener during installation. First install `integrations/native-pool/review_artifact.py` next to `implementation.py`. Apply `deploy/native-pool/review-artifact.patch` from the reviewer directory. Compare the two installed digests with the preflight output before you start the listener.

For a canary, use a new coordinator-approved structured submission with a same-repository pull request and a different default slot head. Record the signed turn, the artifact SHA, the pull request number, and the listener receipt. Verify the slot head before and after the review. The operations service continues to apply its own publication and disposition checks.

To restore the prior version, stop the implementation listener. Restore the saved `implementation.py`. Remove the helper added by this upgrade. Start the prior listener.

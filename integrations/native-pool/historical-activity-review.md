# Review historical activity offline

Use this review when a retained worker outbox contains stale Git command
observations and a stale run end for one historical claim generation. It also
accepts one stale run end with a complete accepted history. The result is a
private review receipt for the coordinator. The receipt records historical
non-delivery. It grants no claim, launch, recovery, or delivery authority.
The outbox rows keep their original delivery status.

## Prepare the private evidence

Use an owner-only directory outside the checkout. Keep the outbox database
and the evidence JSON in mode 0600. Use the original worktree ID as the
database file name. The tool requires the existing slot directory,
`guardian.lock`, the slot's `launch.lock`, and the outbox's sibling
`.lock` file. Use canonical absolute paths. The review takes these locks
without waiting. It stops if a lock is busy or SQLite sidecar files exist.

Collect evidence separately under approved operator access. Retain the
authenticated response bytes and the records that identify where they came
from. Use the original reporter's authorized Tix profile for action history.
The commands below are evidence collection commands for that operator. The
review tool itself does no network access and uses no credentials.

1. Read the historical claim ID and generation from the retained private
   `binding.json` or original authenticated claim response. Confirm the
   task, owner, and expiration against the retained authenticated status
   capture or the approved expired-reassignment checkpoint. The checkpoint
   and original binding must agree. A current status response cannot show a
   superseded lease. Stop if the earlier claim or expiry evidence is missing.
2. Use `tix request GET /tasks/TICKET/revision/effective` to obtain the
   completion evidence. Confirm the returned task ID and copy its completion
   owner, generation and timestamp. The replacement generation must differ
   from the historical generation. The recorded historical expiry must be
   at or before the completion.
3. Use
   `tix request GET '/tasks/TICKET/actions?run_id=RUN_ID&limit=100'`
   to obtain the complete action page for the original run. Keep the exact
   page. The response must have `has_more: false`. The signed read must still
   be authorized for the original reporter. If an authorized complete read is
   no longer available, use an independently authenticated capture of that
   complete read. Stop if this evidence is missing.
4. Use
   `python3 -B integrations/agent-turn/scripts/activity.py WORKTREE_ID`
   to inspect retained run outcomes and delivery reasons. This read does not
   list row sequence numbers. Obtain the approved sequence numbers from the
   private outbox using a read-only SQLite connection. Read only metadata
   needed for the review.

   ```sh
   sqlite3 -readonly "$OUTBOX" \
     "SELECT sequence,run,kind,observed_at,delivery,reason FROM queue WHERE delivery IS NOT 'accepted' ORDER BY sequence;"
   ```

5. Record the review cutoff as Unix seconds. Obtain the SHA-256 digest of
   the quiescent, complete outbox file with `shasum -a 256 "$OUTBOX"`.
   Compare the selected sequences and digest against the approved snapshot.
   If the database has a WAL, journal, or shared-memory sidecar, stop and
   obtain a supported clean snapshot. Do not remove a sidecar to pass
   the check.

Use these evidence JSON fields:

| Field | Required content |
| --- | --- |
| `version` | Integer `1`. |
| `source` | Exact canonical `pool` and `outbox` paths for the approved snapshot and its existing locks. |
| `scope` | `origin`, `project`, `task`, `signer`, `slot` (positive integer), `generation`, `run_id`, `worktree_id`, and `host` from the original run binding and approved slot. |
| `acquisition` | Historical `task`, `owner`, `generation`, `claim_id`, and `expires_at` from step 1. |
| `completion` | `task`, `owner`, `generation`, and `completed_at` from step 2. |
| `action_page` | Complete, unedited response from step 3. |
| `as_of` | Approved review cutoff in Unix seconds. |
| `sequences` | Increasing list of the approved nonaccepted row sequences. |
| `database_sha256` | Lowercase SHA-256 of the complete outbox file. |

Exclude lease tokens, signing secrets, and session credentials from the
evidence file. Transfer its SHA-256 digest separately through the approved
private channel. The tool checks the file against the supplied digest. The
coordinator must verify the digest against the independently authenticated
source captures. The tool does not authenticate an operator-supplied hash
or reconstruct historical receipts from current custody.

## Review

```sh
python3 -B integrations/native-pool/historical_activity_review.py \
  --pool "$POOL" --outbox "$OUTBOX" --evidence "$EVIDENCE" \
  --evidence-sha256 "$APPROVED_EVIDENCE_SHA256" --output "$PROOF"
```

Use a new proof path in a private directory. The tool prints its SHA-256
digest. It compares all accepted records for the selected run with the
authenticated action page. It requires all nonaccepted rows in the outbox
to match the approved sequences and run. It requires the stale
`git_command` rows to precede the sole stale `run_end`. It checks the
approved cutoff, empty overflow table, and source digest before and after
review. Pending rows, unrelated nonaccepted rows, incomplete history,
symlinks, and changes to the snapshot stop the review. The tool does not
alter the outbox, lock files, evidence file, or claim journals.

The coordinator can reference the private proof digest in a signed Tix
disposition. Keep the proof and approved evidence in private custody.
The ordinary lease, activity, and reattachment checks continue to apply.

## Verify with synthetic inputs

```sh
PYTHONDONTWRITEBYTECODE=1 TIXOLOGY_PROFILE_OFFLINE_REVIEW=1 \
  python3 -m unittest discover -s qa -p test_historical_activity_review.py
```

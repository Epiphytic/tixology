# Retrospective evidence collection

Run from a Tix workspace with read access. Choose an explicit batch of up to
50 native task IDs. Include completed work when collecting recent acceptances.

```bash
page=$(tix list --phase ci-migration --newer-than-seconds 604800 --include-completed --limit 50 --json)
printf '%s' "$page" | jq -r '.items[].id' |
  xargs python3 -B integrations/native-pool/retrospective_history.py --state "$HOME/.tix-retrospective" --pages 2
```

For bounded backfill use `--older-than-seconds 604800` instead. Pass a non-null
list `.next_cursor` to `tix list --cursor` with the same selection to walk
older tickets. Revisit existing IDs for late events regardless of acceptance
age. The list cursor belongs to the caller. The reader independently saves
each task's action and comment positions in the private state directory.
Repeat the same batch after interruption or a `more_pages` gap. Each pass
reads at most 20 pages per stream per ticket (default two). Output is one
JSON snapshot per ticket including previously collected rows. Replace each
snapshot when refreshing. Do not sum repeated snapshots.

Use the same trusted workspace throughout a batch. Keep the state directory
private to that account. Local history can outlive source retention. Remove
the cache when retiring access. Never give the database or raw CLI responses
to a model. The reader emits task IDs and metadata only. Within a ticket,
`ref` hashes the source and its native identity with SHA-256 over Python
`json.dumps(..., sort_keys=True)` bytes. Recompute with `digest` to trace
an action by [run ID, event ID], a comment by sequence, a workflow receipt
by event ID, an enrollment by enrollment event, or completion by revision.
Action attempt hashes identify runs and comment attempt hashes identify
claims. Workflow attempt numbers refer to the indicated work revision.
A missing revision or attempt is unknown. Times are source observations
in microseconds. A detached decision is a current snapshot without a
decision timestamp. A missing run end alone cannot establish abandonment.

Partial pages, expired cursors, conflicting evidence, unavailable records
and absent workflow pins have explicit gaps. The server may have reclaimed
events before the first scan. The collector cannot reconstruct them.
A transport interruption requires retry. A denied ticket yields no events.
For QA run these commands from the checkout with the Tix CLI on PATH.

```bash
python3 -B -m unittest discover -s qa -p test_retrospective_history.py
PYTHONPATH="$PWD/crates/native/scripts" python3 -B qa/retrospective_hosts.py
```

# Project history

Use `POST /history` to record an ADR, pull request, or approval.

```json
{
  "id": "retry-policy",
  "path": "/history/decisions/retry-policy/",
  "kind": "adr",
  "title": "Retry policy",
  "commit": "6a02468",
  "affected": ["retry-spec"],
  "document": {
    "summary": "Cap exponential backoff at 30 seconds.",
    "aliases": ["retry budget"]
  }
}
```

The server returns 201 and assigns `recorded_at` as Unix seconds. Supply at least one distinct affected node ID and a hexadecimal commit ID. Use `kind` values `adr`, `pr`, or `approval`. Optional `supersedes` points to an existing typed history entry. Both entries remain available by ID.

Your grant must allow append on the new path and read on each affected node and any superseded entry. To attribute the record to an active task, supply both `task_id` and `lease_token` from your current lease. The server checks the lease in the same transaction as the append. The entry and its affected-node links are immutable after creation.

`GET /history/{id}` returns the typed entry, including its `document` and the affected IDs you can read. The response includes `supersedes` and `task_id` when set and readable. A history entry outside your read grants returns 404.

Use `POST /history/query` with `{"affected":"retry-spec","limit":20}` to list entries for a readable node. Results run newest first by `recorded_at` and then descending ID. The response contains `entries` and `next_cursor`. Pass the returned cursor as `cursor` in the next request with the same `affected` ID. A null cursor marks the last page. The page limit defaults to 20 and accepts 1 through 100. Read grants apply before pagination.

Forest reads and exports use the stored node document. It carries the kind, commit, timestamp, optional summary, string aliases, and the submitted document under `content`. Affected-node links are stored as typed `records` edges, subject to read grants at both endpoints. Existing generic history nodes and their edges remain accessible through forest routes.

## Searching project memory

Send `POST /search` with `{"query":"retry budget","limit":10}`. Each word is a prefix. The default searches readable specifications. Set `include_history` to true to include readable history. Hits contain the node ID, path, tree, title, version and score. A matching title contributes four points, a summary two, and aliases one. Equal scores sort by canonical path. Tasks stay outside the index. An operator can rebuild the index with `POST /search/rebuild` and an empty body.

Add `"history_limit":3` to an export selection to include the three newest readable records attached to the selected structural nodes. The limit accepts whole numbers from 0 through 100. Each record counts once even when it references several selected nodes. Explicitly requested history roots remain accessible at a limit of zero. Capped exports preserve relationships between selected nodes.

# Search project memory

Send a signed `POST /search` request to the project with a JSON body.

```json
{"query":"cafe rec","limit":10,"include_history":false}
```

Search matches spec titles, the string field `document.summary`, and string
entries in `document.aliases`. Supply aliases when writing the node. Edits take
effect in the same transaction as the node update. Set `include_history` to
`true` to include readable history, including superseded entries. Tix are
excluded. All results require a live read grant for their branch.

Queries are case- and accent-insensitive. Each whitespace-separated word is
treated as literal text, and the last token of each word can match a prefix.
All words must match somewhere in a node's indexed fields. For example,
`cafe rec` matches `Café recipes`. Send at most 512 bytes and include at least
one letter or digit. Invalid requests return HTTP 400. The default limit is 20
and the accepted range is 1 to 100.

The response is an array of hits with `id`, `path`, `title`, `tree`, `version`, and
`score`. A match in the title contributes 4, in the summary 2, and in aliases 1.
Higher scores come first, with canonical path breaking ties. Use
`GET /nodes/{id}` for the full document.

The version 4 migration indexes existing specs and history. The project
operator can regenerate the index with a signed `POST /search/rebuild` using
an empty body or `{}`. A successful rebuild returns `{"rebuilt":true}`.

## Search across project records

Set `mode` to `unified` to include specifications, history, tix,
substantive comments, and live, published memory. Unified search uses the
same query rules and limit as the default search.

```json
{"mode":"unified","query":"cache recovery","limit":20,"offset":0}
```

The default `completion` value is `unfinished`. It selects unfinished
tix and their comments. It also omits history when all its readable
affected records are completed tix. History with no readable affected
records remains subject to its own read grants.

Set `completion` to `all` to include completed tix and their records.
Set `completion` to `completed` to search only completed tix.

Unified search matches node titles, IDs, aliases, and text in `summary`,
`description`, and `body`. It also matches comment text and memory IDs and
body text. Heartbeats and comments that only report a lease renewal do not
give hits. Each source must have a current read grant. A memory must have
current read permission on all of its linked tix and phases. If it has no
such links, it requires read permission on `/task/`. Search does not renew
memory retention.

Set `scope.path` to restrict search to a canonical branch. A memory must
have at least one authorization path in the branch. Supply the applicable
memory scope arrays in `scope` to narrow the memory hits. For each supplied
array, a memory with values for that field must have at least one matching
value. A missing or empty array puts no restriction on that field. See the
[memory scope fields](agent-knowledge.md#save-and-read-memory-ak08).

The result contains `hits`, `total`, and `next_offset`. The service checks
access, branch scope, completion, and memory lifetime before it scores or counts hits. A hit
scores 4 for its title, 2 for its body, and 1 for its aliases and ID. The
service adds these values when multiple fields match. It sorts equal
scores by path, kind, and source ID. A memory has no path. Set `offset`
to `next_offset` to read the next page. A null `next_offset` indicates the
end. Each request uses the current project data and grants.

Each hit gives its `kind`, `id`, `path`, `title`, `excerpt`, `score`,
`evidence`, `verification`, and `recorded_at`. A null date indicates that
the source has no recorded date. A comment gives its `ticket_id` and
`sequence`. When its revision is known, `version` gives that revision and
`stale` tells whether the ticket uses a different revision. A comment is a
report. A memory gives its published confidence as `verification`, and
`challenged` tells whether its evidence is disputed. A history hit gives
its recorded commit when available. A tix gives `status` as `active` or
`completed`.

Migration 112 adds the unified search index and indexes existing records.
The project operator can regenerate both indexes with the rebuild route.

Use `tix search QUERY` to get unified results. Use `--path` for a branch
and `--offset` for the next page. Use `--include-completed` to include
completed tix and their records. Use `--completed-only` to search only
completed tix. Use `--json` for the same fields as the signed route.

## Search by a previous-work selector

Set `mode` to `previous_work` to find applicable work by ticket, phase,
file, component, capability, symbol, or error signature. See
[Find previous work](agent-knowledge.md#find-previous-work-ak11) for the
request and evidence fields. Use `tix knowledge`, `tix history`, or
`tix decisions` to get these results from the CLI.

Set `view` to `history` to include decisions, attempts, fixes, changes, pull
requests, and comments. Set `view` to `decisions` for decisions only. Both
views filter results before the result limit. Omit `view` for all result
kinds.

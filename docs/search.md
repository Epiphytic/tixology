# Search project memory

Send a signed `POST /search` request to the project with a JSON body.

```json
{"query":"cafe rec","limit":10,"include_history":false}
```

Search matches spec titles, the string field `document.summary`, and string
entries in `document.aliases`. Supply aliases when writing the node. Edits take
effect in the same transaction as the node update. Set `include_history` to
`true` to include readable history, including superseded entries. Tasks are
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

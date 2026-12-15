# Find duplicate ticket candidates

Run `tix duplicates TICKET` to find readable tickets that may describe
the same work. The command does not change a ticket or record a
resolution. By default, it searches unfinished tickets. Add
`--include-completed` to include successful and unsuccessful terminal
outcomes. You can use a resolved ticket as the input in both modes.

Use a proposed title and document to check before you create a ticket.

```sh
tix duplicates demo-17 --limit 5 --json
tix duplicates --proposed proposed.json --json
```

`proposed.json` contains a `title` and an optional `document` with
the same fields as a ticket document. Use `--proposed -` for standard
input. Use `--limit` to request from 1 to 50 candidates. The default
is 10.

## Read the ranking

The service adds a fixed weight for each matching reason. More values
for the same reason do not add weight. Matching uses these reasons.

| Reason in JSON | Weight | Evidence |
| --- | ---: | --- |
| `recorded_resolution` | 120 | A recorded duplicate or supersession links the two tickets in either direction. |
| `external_reference` | 100 | A shared exact `external_ref` or an external reference target with relation `trackedAs`, `references` or `cites`. |
| `error_signature` | 70 | A shared exact value in `error_signature` or `error_signatures`. |
| `normalized_title` | 55 | The same words in the same order after case and punctuation normalization. At least two distinct, informative words are necessary. |
| `similar_text` | 28 | At least four shared informative words in the summary, description or body and at least half of the combined distinct words. |
| `shared_file` | 14 | Shared values in `files`, `affected.files` or `affected.paths`. |
| `shared_capability` | 12 | Shared values in `capabilities` or `affected.capabilities`. |
| `shared_specification` | 10 | Both tickets have native `references` edges to a readable specification. |

The minimum score is 25. A shared file or specification alone does not
produce a candidate. Ties sort by task path and then by ticket ID.
Review the evidence before using a [ticket resolution](../ticket-fields.md).

The signed endpoint is `POST /tasks/duplicates`. It accepts either
`ticket` or `proposed`, plus optional `limit` and `include_completed`.
The version 1 JSON response contains `matches` and `truncated`.
Each match contains `id`, `path`, `title`, `status`, `score`, and
`reasons`. Each reason contains `kind`, `weight`, and `shared`.
The shared count is the number of matching values or words represented
by that reason. Exact values and source documents stay out of the
response.

The service checks read access before scoring. It does not use hidden
tickets or references to unreadable specifications. It does not follow
a resolution chain through a hidden ticket.

## Search limits

The service reads up to 32 readable task branches and up to 32 exact
keys from the input. Each exact key supplies up to 64 candidates.
Specification and resolution links each supply up to 64 candidates.
The indexed title and text searches each supply up to 128 candidates.
The service scores up to 384 candidates. The `truncated` value is true
if a search or result limit excluded candidates. Fuzzy matching works
on at most the first 4 KiB of ticket text. A proposed ticket supplies
document fields and cannot supply existing graph edges or resolution
records.

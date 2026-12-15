# Memory eligibility for delivery

Use `tix learn eligible` to ask which memories qualify for delivery to the
current logical session. The CLI uses its normal project credential and the
session proof from [memory session setup](memory-criticality.md). The command
reads JSON from standard input by default. Use `--json FILE` to read a file.

```sh
tix learn eligible --json - <<'JSON'
{"scope":{"tickets":["TASK"],"files":["src/cache.rs"]}}
JSON
```

Omit `ids` to discover relevant records, including records whose IDs the
caller does not know. To check known candidates, supply up to 64 IDs:

```json
{"scope":{"tickets":["TASK"],"files":["src/cache.rs"]},"ids":["cache-regression"],
 "policy":{"threshold":40,"decay_per_day":8,"brand_new_seconds":1800}}
```

The underlying endpoint is signed `POST /memory-eligibility`. The request
proof must bind that exact route, its body and the authenticated project
principal. A missing or invalid destination proof fails the request. A
record without both creator and meaningful revision attribution is omitted.
A record created or meaningfully edited by the destination session is
also omitted, even if it is critical or new.

## Scope and authorization

Supply at least one ticket, phase or canonical repository file in `scope`.
Every populated applicability selector on a memory must intersect the
corresponding selector in the request. For example, a task-and-file memory
must match both the task and the file. A project-wide memory can apply to
an authorized context with additional selectors.

The server checks read grants on request anchors and on all memory anchors.
A file selector only narrows relevance. It cannot grant access. A file-only
request and a memory with no ticket or phase anchor require project-wide
task read access. A task-and-file request can use a task-scoped grant for
memories readable under that grant. The published record must still be live
under its configured expiry and lifetime binding. Inactive, unauthorized,
irrelevant, self-originated and unattributed records do not appear in the
response.

## Score and rank

Scores and times use integers. The server uses its current Unix time in
seconds. It rejects future publication or meaningful revision timestamps.

| Policy field | Default | Allowed values |
| --- | ---: | --- |
| `threshold` | 30 | 1 through 100 |
| `decay_per_day` | 5 | 1 through 100 |
| `brand_new_seconds` | 3,600 | 0 through 86,400. Use zero to disable automatic new status for delivery. |

The base scores for critical, high, medium and low are 100, 80, 60 and 40.
Subtract the integer floor of
`decay_per_day × (now − meaningful_at) / 86400`, with a minimum score of
zero. Ordinary records qualify when their score is equal to or greater
than `threshold`. A meaningful change updates the age basis. A promotion
or demotion does not reset publication time or extend the explicit new
window.

Critical records, newly published records and records within their
explicit new window qualify regardless of score, subject to the same
authorization, relevance, lifetime and session rules. A new window ends
at its exclusive deadline. Eligibility returns one reason per candidate
in precedence order: `critical`, `brand_new`, `explicit_new`,
`score_threshold`.

The response format is `memory-delivery-eligibility-v1`. It returns the
verified destination session, evaluation time, applied policy, and
candidate entries with the ID, criticality, meaningful revision and time,
creator and editor session, score, reason and rank. It contains no memory
body or evidence. Sort by rank descending, meaningful time descending,
and ID ascending. Rank separates critical, new and ordinary candidates
in that order. Use the rank supplied by the server.

## Discovery and delivery

Discovery considers 64 readable, applicable and attributable records per
page by default, before the score threshold. Set `page_size` to any value
from 1 through 256 when you need a different examination bound. The server can return an
empty page with `next_cursor` when scores are below the threshold. Send
that cursor as `after` with the same scope and policy on the next request.
The cursor identifies the last readable candidate in lexical ID order.
Earlier expiry and retirement do not shift subsequent records. New
records inserted before the cursor can appear in the next discovery scan
started without a cursor. Known-ID requests do not accept `after` or
`page_size`.
If more than 4,096 metadata rows must pass to the application to finish a
page, the server returns 413. Narrow the scope or send known IDs in
batches in that case.

The consumer may merge the scored pages with the same ordering above.
Use the returned session and meaningful revision for delivery
deduplication. Fetch content separately through the authorized memory
read. Check that the read still has the selected revision and attributed
sessions before displaying it. If it changed, recheck eligibility.
Existing search and direct memory reads remain available for low-scoring
and unattributed records. For automatic delivery and supported host events,
see [live memory in assigned agents](live-memory-delivery.md).

## Verification

Run `cargo test --locked --manifest-path crates/domain/Cargo.toml --lib
knowledge_memory::` for fixed-clock policy, attribution and pagination
tests. Run `qa/memory_eligibility.py --native NATIVE --signer FIXTURE_SIGNER`
or replace `--native NATIVE` with `--worker-config CONFIG` for signed
qualification. The fixture uses one readable and one hidden synthetic
ticket. It also checks that a critical record beyond the first page is
found after an earlier candidate expires.

On the local native debug-profile SQLite host, median signed request time
was 26.14 ms for the representative ticket-and-file scope and 28.37 ms for
the 257-row bounded-page workload. On local workerd, the respective medians
were 8.96 ms and 12.22 ms. Each measurement used 12 requests and includes
signature generation, the local HTTP transport and service execution.

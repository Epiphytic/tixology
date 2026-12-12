# Repository RDF publication budgets

Run with the locked RDFLib environment described in the
[Geas qualification](../docs/geas-projection-qualification.md).

```sh
python3 -B qa/test_rdf_repository_profile.py
python3 -B qa/rdf_repository_profile.py --revision 955d7895
```

The profiler resolves one Git commit. It follows the repository sync
parser's import closure, sorts triples using the lexical serializer and
assigns blank labels in encounter order. Each manifest uses greedy packing.
The report includes SHA-256 checksums of files, packed bytes and manifests.
Exact paths distinguish module names. Shared triples can make the sum
of individual file counts larger than the deduplicated graph count.

An over-budget graph selects its constituent files for separate measurement.
Check `oversized_files` before assuming every file fits. This tool measures
input sizes offline. It does not publish shards or predict authorization,
validation, retained storage or graph visibility. A manifest can describe
a transfer that the publication endpoint will reject.

## Reproduced inputs

The 10 December draft of [PR 213](https://github.com/Epiphytic/tixology/pull/213)
used `00a55183` for its repository data. The table recomputes those inputs
and the 12 December baseline at `955d7895` with the same current profiler.

| Revision | Family | Files | Statements | Wire bytes | Parts |
| --- | --- | ---: | ---: | ---: | ---: |
| 00a55183 | History | 14 | 11,906 | 2,327,578 | 50 |
| 00a55183 | Specification | 14 | 5,244 | 1,179,795 | 25 |
| 00a55183 | Vocabulary | 1 | 60 | 7,078 | 1 |
| 955d7895 | History | 14 | 15,819 | 3,091,276 | 67 |
| 955d7895 | Specification | 14 | 6,963 | 1,596,640 | 33 |
| 955d7895 | Vocabulary | 1 | 94 | 12,236 | 1 |

History exceeded 8,192 statements and 2 MiB at both revisions. It also
exceeded 64 parts at the second revision. All individual history files
fit at both revisions. The other two families fit as complete graphs.
At `955d7895` the JSON output including its final newline had SHA-256
`dd76dfc0f530e0b4ceb4476f97a9ae83c8fca80135f9fd7801a60105885403e5`.

The [signed benchmarks](README.md) cover both hosts. PRs 341 through 346
supersede the draft's host timings. In particular, 100,000 assertions
can be indexed across multiple sources while one publication remains
subject to the per-source limits.

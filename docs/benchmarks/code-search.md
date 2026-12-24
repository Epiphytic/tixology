# Comparative Code and Ontology Search Benchmarks

This file records the latest comparative search benchmark results for `tix`, `semble`, and `rg`.

- Latest commit: `0d3143e5f2db`
- Recorded at: `2026-12-24T23:47:19Z`
- Machine-readable source: `docs/benchmarks/code-search.json`
- Benchmark script: `qa/code_search_comparative_benchmark.py`

## Workload

| Tracked files | Dev queries | Held-out queries | Unified host queries | Warm rounds | Ontology modules |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2535 | 25 | 10 | 10 | 3 | 5 |

## Exact commands

- `rg`: `rg --sort path (-n --no-heading --max-count 1 --max-columns 240 + --files) --glob !docs/ontology/code/** --glob !target/** <query> . (top 5 unique files)`
- `semble`: `semble search <query> . -k 5 --max-snippet-lines 10 --content code docs`
- `tix`: `tix code search <query> --limit 5 --no-telemetry`

## Dev query set

| Tool | Exact@1 | Exact@5 | Recall@5 | MRR | NDCG@5 | Prec@5 | True neg rate | Mean bytes | Mean tokens | Cold ms | p50 ms | p95 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| rg | 0.364 | 0.545 | 0.508 | 0.439 | 0.445 | 0.218 | 1.000 | 402.9 | 101.1 | 57.4 | 54.3 | 57.8 |
| semble | 0.409 | 0.682 | 0.636 | 0.545 | 0.555 | 0.148 | 0.000 | 3009.4 | 752.8 | 24803.4 | 973.1 | 993.1 |
| tix | 0.727 | 0.818 | 0.795 | 0.765 | 0.761 | 0.467 | 0.667 | 590.4 | 148.0 | 3361.0 | 816.6 | 1291.9 |

## Held-out query set

| Tool | Exact@1 | Exact@5 | Recall@5 | MRR | NDCG@5 | Prec@5 | True neg rate | Mean bytes | Mean tokens | Cold ms | p50 ms | p95 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| rg | 0.444 | 0.778 | 0.778 | 0.550 | 0.605 | 0.222 | 1.000 | 390.4 | 98.0 | 57.4 | 55.0 | 60.3 |
| semble | 0.667 | 0.778 | 0.778 | 0.722 | 0.737 | 0.156 | 0.000 | 2726.8 | 682.0 | 24803.4 | 985.3 | 999.7 |
| tix | 0.889 | 0.889 | 0.889 | 0.889 | 0.889 | 0.583 | 1.000 | 518.6 | 130.0 | 3361.0 | 843.8 | 983.7 |

## Unified search across SQLite and local workerd

| Host | Queries | Exact@5 | Recall@5 | MRR | NDCG@5 | True neg rate | Mean tokens | p50 ms | p95 ms | Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| sqlite | 10 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 470.1 | 25.7 | 26.7 | yes |
| workerd | 10 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 470.1 | 6.3 | 7.1 | yes |

## Results by query class (dev set)

| Query class | Tool | Queries | Recall@5 | MRR | NDCG@5 | Mean tokens | p50 ms |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| concept | rg | 5 | 0.000 | 0.000 | 0.000 | 108.2 | 54.7 |
| concept | semble | 5 | 0.900 | 0.600 | 0.668 | 856.6 | 925.3 |
| concept | tix | 5 | 0.400 | 0.267 | 0.300 | 191.4 | 848.3 |
| cross_file_ownership | rg | 5 | 0.833 | 0.867 | 0.806 | 135.2 | 54.5 |
| cross_file_ownership | semble | 5 | 0.500 | 0.500 | 0.449 | 745.8 | 928.7 |
| cross_file_ownership | tix | 5 | 0.700 | 0.800 | 0.723 | 172.0 | 993.0 |
| exact_symbol | rg | 5 | 0.800 | 0.567 | 0.626 | 88.0 | 54.2 |
| exact_symbol | semble | 5 | 1.000 | 1.000 | 1.000 | 689.2 | 978.4 |
| exact_symbol | tix | 5 | 1.000 | 1.000 | 1.000 | 130.8 | 572.6 |
| negative_ambiguous | rg | 5 | 0.500 | 0.250 | 0.315 | 54.2 | 54.5 |
| negative_ambiguous | semble | 5 | 1.000 | 0.750 | 0.815 | 706.4 | 986.2 |
| negative_ambiguous | tix | 5 | 1.000 | 0.750 | 0.815 | 80.0 | 864.0 |
| ontology_capability | rg | 5 | 0.400 | 0.400 | 0.400 | 120.0 | 53.9 |
| ontology_capability | semble | 5 | 0.000 | 0.000 | 0.000 | 765.8 | 981.9 |
| ontology_capability | tix | 5 | 1.000 | 1.000 | 1.000 | 166.0 | 816.6 |

## Progression history

| Commit | Recorded | tix dev R@5 | tix dev MRR | tix dev tok | tix dev p50 ms | tix held-out R@5 | semble R@5 | rg R@5 | sqlite p50 ms | workerd p50 ms | Note |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `ded5c313` | 2026-12-24T22:57:38Z | 0.795 | 0.765 | 144.8 | 800.2 | 1.000 | 0.614 | 0.394 | 25.1 | 6.4 | Comparative baseline (tix vs semble vs rg; SQLite + workerd) |
| `0d3143e5` | 2026-12-24T23:47:19Z | 0.795 | 0.765 | 148.0 | 816.6 | 0.889 | 0.636 | 0.508 | 25.7 | 6.3 | Clean uncontaminated isolated benchmark after v1 review fixes (B7/B8/A1-A5) |

## Update requirement

Every future search or ontology improvement ticket and pull request must re-run `python3 -B qa/code_search_comparative_benchmark.py --update-published`.
Commit the updated `docs/benchmarks/code-search.json` and `docs/benchmarks/code-search.md` files and keep previous rows in the progression history table.

## Notes

- Ran inside an isolated clean git archive checkout with qa/code_search_comparative_benchmark.py, qa/test_code_search_comparative_benchmark.py, and docs/benchmarks/ removed before indexing.
- tix cache and semble index started 100% empty inside the isolated checkout; developer telemetry logs were untouched.
- Semble ran with isolated HOME/XDG dirs and offline HF_HOME cache (--content code docs).
- Token counts use the conservative ceil(bytes / 4) estimator on raw returned stdout/JSON bytes; Precision@5 deduplicates returned file paths across all tools.
- Single telemetry-enabled tix code search sample wall time (isolated checkout): 586.8 ms.
- SQLite and local workerd unified search imported 5 checked-in docs/ontology/specification/*.ttl modules into /spec/repository/ and verified identical hit ordering on every query.

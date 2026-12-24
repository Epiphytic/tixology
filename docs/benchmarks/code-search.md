# Comparative Code and Ontology Search Benchmarks

This file records the latest comparative search benchmark results for `tix`, `semble`, and `rg`.

- Latest commit: `ded5c3134998`
- Recorded at: `2026-12-24T22:57:38Z`
- Machine-readable source: `docs/benchmarks/code-search.json`
- Benchmark script: `qa/code_search_comparative_benchmark.py`

## Workload

| Tracked files | Dev queries | Held-out queries | Unified host queries | Warm rounds | Ontology modules |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2528 | 25 | 10 | 10 | 3 | 5 |

## Exact commands

- `rg`: `rg -n --no-heading --max-count 1 --max-columns 240 --glob !docs/ontology/code/** --glob !target/** <query> . (top 5 lines)`
- `semble`: `semble search <query> . -k 5 --max-snippet-lines 10 --content code docs`
- `tix`: `tix code search <query> --limit 5 --no-telemetry`

## Dev query set

| Tool | Exact@1 | Exact@5 | Recall@5 | MRR | NDCG@5 | Prec@5 | True neg rate | Mean bytes | Mean tokens | Cold ms | p50 ms | p95 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| rg | 0.091 | 0.394 | 0.394 | 0.204 | 0.251 | 0.126 | 0.000 | 467.7 | 117.3 | 38.7 | 43.0 | 54.3 |
| semble | 0.364 | 0.682 | 0.614 | 0.508 | 0.524 | 0.145 | 0.000 | 3211.6 | 803.4 | 30679.9 | 962.0 | 984.1 |
| tix | 0.727 | 0.818 | 0.795 | 0.765 | 0.761 | 0.493 | 0.667 | 577.1 | 144.8 | 556.7 | 800.2 | 1272.3 |

## Held-out query set

| Tool | Exact@1 | Exact@5 | Recall@5 | MRR | NDCG@5 | Prec@5 | True neg rate | Mean bytes | Mean tokens | Cold ms | p50 ms | p95 ms |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| rg | 0.000 | 0.556 | 0.556 | 0.241 | 0.321 | 0.180 | 0.000 | 450.4 | 112.9 | 38.7 | 47.0 | 54.6 |
| semble | 0.556 | 0.778 | 0.778 | 0.648 | 0.681 | 0.156 | 0.000 | 3055.6 | 764.3 | 30679.9 | 961.5 | 977.4 |
| tix | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.667 | 1.000 | 495.7 | 124.2 | 556.7 | 820.7 | 966.4 |

## Unified search across SQLite and local workerd

| Host | Queries | Exact@5 | Recall@5 | MRR | NDCG@5 | True neg rate | Mean tokens | p50 ms | p95 ms | Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| sqlite | 10 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 361.3 | 25.1 | 71.5 | yes |
| workerd | 10 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 361.3 | 6.4 | 7.0 | yes |

## Results by query class (dev set)

| Query class | Tool | Queries | Recall@5 | MRR | NDCG@5 | Mean tokens | p50 ms |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| concept | rg | 15 | 0.000 | 0.000 | 0.000 | 118.0 | 44.3 |
| concept | semble | 15 | 0.800 | 0.567 | 0.591 | 872.4 | 909.4 |
| concept | tix | 15 | 0.400 | 0.267 | 0.300 | 191.4 | 839.3 |
| cross_file_ownership | rg | 15 | 0.000 | 0.000 | 0.000 | 169.5 | 39.1 |
| cross_file_ownership | semble | 15 | 0.500 | 0.367 | 0.388 | 820.0 | 912.7 |
| cross_file_ownership | tix | 15 | 0.700 | 0.800 | 0.723 | 163.4 | 982.9 |
| exact_symbol | rg | 15 | 0.733 | 0.280 | 0.393 | 90.7 | 44.1 |
| exact_symbol | semble | 15 | 1.000 | 1.000 | 1.000 | 732.6 | 966.3 |
| exact_symbol | tix | 15 | 1.000 | 1.000 | 1.000 | 130.8 | 562.1 |
| negative_ambiguous | rg | 15 | 0.500 | 0.194 | 0.272 | 73.9 | 43.0 |
| negative_ambiguous | semble | 15 | 1.000 | 0.750 | 0.815 | 725.4 | 974.3 |
| negative_ambiguous | tix | 15 | 1.000 | 0.750 | 0.815 | 80.0 | 844.7 |
| ontology_capability | rg | 15 | 0.800 | 0.540 | 0.604 | 134.6 | 43.2 |
| ontology_capability | semble | 15 | 0.000 | 0.000 | 0.000 | 866.4 | 973.3 |
| ontology_capability | tix | 15 | 1.000 | 1.000 | 1.000 | 158.2 | 800.2 |

## Progression history

| Commit | Recorded | tix dev R@5 | tix dev MRR | tix dev tok | tix dev p50 ms | tix held-out R@5 | semble R@5 | rg R@5 | sqlite p50 ms | workerd p50 ms | Note |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `ded5c313` | 2026-12-24T22:57:38Z | 0.795 | 0.765 | 144.8 | 800.2 | 1.000 | 0.614 | 0.394 | 25.1 | 6.4 | Comparative baseline (tix vs semble vs rg; SQLite + workerd) |

## Update requirement

Every future search or ontology improvement ticket and pull request must re-run `python3 -B qa/code_search_comparative_benchmark.py --update-published`.
Commit the updated `docs/benchmarks/code-search.json` and `docs/benchmarks/code-search.md` files and keep previous rows in the progression history table.

## Notes

- Semble ran via ~/.local/bin/semble with isolated HOME/XDG dirs and offline HF_HOME cache (--content code docs).
- Token counts use the conservative ceil(bytes / 4) estimator on raw returned stdout/JSON bytes.
- Single telemetry-enabled tix code search sample wall time: 573.4 ms.
- SQLite and local workerd unified search imported 5 checked-in docs/ontology/specification/*.ttl modules into /spec/repository/ and verified identical hit ordering on every query.

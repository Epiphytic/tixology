# RCP-08 operations latency benchmark (Python vs. Rust `tix`)

Commit: `d5f83fa4c33cebb405beb0f1b9542d7fdcc5d289`  
Build mode: `release`  
Generated: `2026-12-25T06:52:16Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ci release bump | `ok` | 16.93 | 18.25 | 4.04 | 5.02 | 4.19x | 3.63x |
| ci bridge beads-digest | `ok` | 18.84 | 20.44 | 3.95 | 4.44 | 4.77x | 4.60x |
| ci bridge queue-watcher-poll | `ok` | 30.95 | 32.70 | 13.01 | 14.14 | 2.38x | 2.31x |
| pool roster slots | `ok` | 14.58 | 15.95 | 3.85 | 4.21 | 3.79x | 3.79x |
| pool scheduler-guard owns | `ok` | 15.91 | 17.43 | 4.02 | 4.47 | 3.96x | 3.90x |
| ontology batch status | `ok` | 19.93 | 21.29 | 3.93 | 4.33 | 5.07x | 4.91x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp08_ops.py --update-published
```

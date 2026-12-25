# RCP-08 operations latency benchmark (Python vs. Rust `tix`)

Commit: `9c7a307cb3302a2b792ee4b4ed793223191c8048`  
Build mode: `release`  
Generated: `2026-12-25T06:17:23Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ci release bump | `ok` | 20.92 | 23.25 | 4.06 | 4.61 | 5.15x | 5.05x |
| ci bridge beads-digest | `ok` | 24.29 | 25.13 | 4.01 | 4.60 | 6.06x | 5.47x |
| ci bridge queue-watcher-poll | `ok` | 36.74 | 38.98 | 13.02 | 14.06 | 2.82x | 2.77x |
| pool roster slots | `ok` | 16.72 | 19.25 | 4.02 | 4.34 | 4.16x | 4.43x |
| pool scheduler-guard owns | `ok` | 18.93 | 21.90 | 4.05 | 4.49 | 4.68x | 4.88x |
| ontology batch status | `ok` | 28.05 | 29.26 | 4.26 | 4.75 | 6.58x | 6.16x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp08_ops.py --update-published
```

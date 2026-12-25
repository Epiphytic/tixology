# RCP-08 operations latency benchmark (Python vs. Rust `tix`)

Commit: `b35284feddc98f72d3cf1679b5ed89f2626d0b11`  
Build mode: `release`  
Generated: `2026-12-25T07:16:16Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ci release bump | `ok` | 17.07 | 18.09 | 3.89 | 4.36 | 4.39x | 4.15x |
| ci bridge beads-digest | `ok` | 18.98 | 19.95 | 4.06 | 4.56 | 4.67x | 4.37x |
| ci bridge queue-watcher-poll | `ok` | 30.80 | 33.96 | 13.00 | 15.08 | 2.37x | 2.25x |
| pool roster slots | `ok` | 14.55 | 15.78 | 3.93 | 4.63 | 3.70x | 3.40x |
| pool scheduler-guard owns | `ok` | 15.79 | 16.76 | 4.03 | 4.50 | 3.91x | 3.73x |
| ontology batch status | `ok` | 19.92 | 21.02 | 3.94 | 4.82 | 5.05x | 4.36x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp08_ops.py --update-published
```

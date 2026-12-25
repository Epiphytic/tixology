# RCP-08 operations latency benchmark (Python vs. Rust `tix`)

Commit: `61338a088de8e7f9752a525d26d15e2908607b8b`  
Build mode: `release`  
Generated: `2026-12-25T05:34:32Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ci release bump | `ok` | 21.36 | 24.23 | 4.62 | 5.00 | 4.62x | 4.84x |
| ci bridge beads-digest | `ok` | 24.39 | 26.04 | 4.66 | 5.33 | 5.23x | 4.89x |
| ci bridge queue-watcher-poll | `ok` | 42.87 | 44.82 | 13.00 | 14.04 | 3.30x | 3.19x |
| pool roster slots | `ok` | 17.11 | 17.83 | 4.61 | 4.91 | 3.71x | 3.63x |
| pool scheduler-guard owns | `ok` | 19.73 | 21.21 | 4.79 | 5.17 | 4.12x | 4.10x |
| ontology batch status | `ok` | 28.71 | 29.77 | 4.61 | 5.17 | 6.23x | 5.76x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp08_ops.py --update-published
```

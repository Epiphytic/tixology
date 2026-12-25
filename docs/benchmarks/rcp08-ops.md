# RCP-08 operations latency benchmark (Python vs. Rust `tix`)

Commit: `bb3396ebb853cede2069e1e70d4458f4b4309662`  
Build mode: `release`  
Generated: `2026-12-25T06:00:04Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ci release bump | `ok` | 23.88 | 25.58 | 4.75 | 5.29 | 5.03x | 4.84x |
| ci bridge beads-digest | `ok` | 28.34 | 29.51 | 5.24 | 5.70 | 5.41x | 5.18x |
| ci bridge queue-watcher-poll | `ok` | 43.76 | 46.73 | 13.65 | 15.02 | 3.21x | 3.11x |
| pool roster slots | `ok` | 20.61 | 21.89 | 5.04 | 5.60 | 4.09x | 3.91x |
| pool scheduler-guard owns | `ok` | 21.91 | 24.24 | 5.10 | 5.59 | 4.30x | 4.33x |
| ontology batch status | `ok` | 33.18 | 35.05 | 5.05 | 5.77 | 6.57x | 6.08x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp08_ops.py --update-published
```

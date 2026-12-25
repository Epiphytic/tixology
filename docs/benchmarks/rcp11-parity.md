# RCP-11 Parity, Binary-Size, and Python Retirement Benchmark

Commit: `8eca574ab64593daf3f770828efeb9bce7566e32`  
Host: `macOS-26.6-arm64-arm-64bit-Mach-O (arm64)`  
Build mode: `release`  
Generated: `2026-12-25T09:43:41Z`  
Warm rounds per scenario: `30`

## Python footprint (before vs. after RCP-11)

| Metric | Baseline (`08902622`) | After RCP-11 | Delta | Reduction |
| --- | ---: | ---: | ---: | ---: |
| Tracked non-QA `.py` files | 210 | 130 | -80 | 38.1% |
| Tracked non-QA `.py` lines | 63,604 | 34,865 | -28,739 | 45.2% |

## Clean release binary and WASM bundle sizes

| Artifact | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) |
| --- | ---: | ---: | ---: |
| `crates/cli/target/release/tix` | 30,417,344 | 12,611,552 | n/a |
| `auth_bg.wasm` (from `dashboard-web-wasm.json`) | 123,547 | 55,255 | 46,350 |
| `platform_bg.wasm` (from `dashboard-web-wasm.json`) | 740,603 | 285,630 | 230,401 |

## Before/after latency parity (Python vs. Rust `tix`, 12 scenarios)

| Group | Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `turn-hooks` | SessionStart (claude) | `ok` | 96.96 | 110.12 | 157.22 | 202.17 | 0.62x | 0.54x |
| `turn-hooks` | PreToolUse allow (claude) | `ok` | 69.78 | 74.74 | 80.86 | 101.96 | 0.86x | 0.73x |
| `turn-hooks` | PreToolUse deny obligation (claude) | `ok` | 70.22 | 83.34 | 81.96 | 107.17 | 0.86x | 0.78x |
| `turn-hooks` | PreToolUse allow (codex) | `ok` | 69.03 | 73.29 | 64.39 | 97.60 | 1.07x | 0.75x |
| `turn-hooks` | PreToolUse allow (agy) | `ok` | 70.58 | 74.57 | 78.93 | 102.61 | 0.89x | 0.73x |
| `turn-hooks` | Stop (claude) | `ok` | 123.36 | 142.51 | 164.74 | 212.23 | 0.75x | 0.67x |
| `rcp08-ops` | ci release bump | `ok` | 18.57 | 19.66 | 4.05 | 5.09 | 4.58x | 3.86x |
| `rcp08-ops` | ci bridge beads-digest | `ok` | 22.12 | 25.60 | 4.06 | 4.85 | 5.44x | 5.28x |
| `rcp08-ops` | ci bridge queue-watcher-poll | `ok` | 37.56 | 39.44 | 13.94 | 15.08 | 2.69x | 2.62x |
| `rcp08-ops` | pool roster slots | `ok` | 15.11 | 15.80 | 4.06 | 4.63 | 3.72x | 3.41x |
| `rcp08-ops` | pool scheduler-guard owns | `ok` | 17.50 | 18.39 | 4.04 | 4.42 | 4.33x | 4.16x |
| `rcp08-ops` | ontology batch status | `ok` | 25.23 | 26.70 | 4.07 | 4.46 | 6.20x | 5.98x |

## Observations

All six `rcp08-ops` scenarios achieve 2.69x to 6.20x p50 speedup on the clean release `tix` binary (4.04 to 13.94 ms versus 15.11 to 37.56 ms in Python).
The six subprocess-heavy `turn-hooks` fixtures measure 0.62x to 1.07x p50 on the 30.4 MiB full-platform release CLI binary under pool host load (compare earlier [turn-hooks.md](turn-hooks.md) at `0865ca94` prior to linking RCP-06 through RCP-13 crates).

## Reproduce

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp11_parity.py --tix-bin crates/cli/target/release/tix --update-published
```

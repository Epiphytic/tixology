# RCP-11 Parity, Binary-Size, and Python Retirement Benchmark

Commit: `641a2bb01249ed08c7d2b79ce225f72f00a9109d`  
Host: `macOS-26.6-arm64-arm-64bit-Mach-O (arm64)`  
Build mode: `release`  
Generated: `2026-12-25T09:39:21Z`  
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
| `turn-hooks` | SessionStart (claude) | `ok` | 88.74 | 93.35 | 146.23 | 187.27 | 0.61x | 0.50x |
| `turn-hooks` | PreToolUse allow (claude) | `ok` | 72.31 | 77.00 | 80.44 | 98.40 | 0.90x | 0.78x |
| `turn-hooks` | PreToolUse deny obligation (claude) | `ok` | 72.54 | 75.40 | 69.99 | 105.71 | 1.04x | 0.71x |
| `turn-hooks` | PreToolUse allow (codex) | `ok` | 72.58 | 74.73 | 77.34 | 98.19 | 0.94x | 0.76x |
| `turn-hooks` | PreToolUse allow (agy) | `ok` | 72.07 | 75.85 | 71.86 | 97.37 | 1.00x | 0.78x |
| `turn-hooks` | Stop (claude) | `ok` | 117.43 | 132.31 | 151.86 | 193.37 | 0.77x | 0.68x |
| `rcp08-ops` | ci release bump | `ok` | 19.85 | 20.82 | 4.50 | 4.69 | 4.41x | 4.44x |
| `rcp08-ops` | ci bridge beads-digest | `ok` | 23.23 | 25.33 | 4.50 | 5.39 | 5.17x | 4.70x |
| `rcp08-ops` | ci bridge queue-watcher-poll | `ok` | 40.06 | 42.90 | 13.00 | 17.86 | 3.08x | 2.40x |
| `rcp08-ops` | pool roster slots | `ok` | 16.17 | 17.84 | 4.47 | 5.37 | 3.62x | 3.32x |
| `rcp08-ops` | pool scheduler-guard owns | `ok` | 18.53 | 20.65 | 4.54 | 4.86 | 4.08x | 4.25x |
| `rcp08-ops` | ontology batch status | `ok` | 26.74 | 29.46 | 4.50 | 4.74 | 5.94x | 6.22x |

## Reproduce

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp11_parity.py --tix-bin crates/cli/target/release/tix --update-published
```

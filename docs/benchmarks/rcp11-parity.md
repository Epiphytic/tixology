# RCP-11 Parity, Binary-Size, and Python Retirement Benchmark

Commit: `d222f60c7e275ef2395547d13841dea0097de5ee`  
Host: `macOS-26.6-arm64-arm-64bit-Mach-O (arm64)`  
Load average (1m / 5m / 15m): `3.09 / 3.29 / 3.67`  
Build mode: `release`  
Generated: `2026-12-25T10:18:25Z`  
Warm rounds per scenario: `30`

## Python footprint (before vs. after RCP-11)

| Metric | Baseline (`641a2bb0`) | After RCP-11 | Delta | Reduction |
| --- | ---: | ---: | ---: | ---: |
| Tracked non-QA `.py` files | 210 | 209 | -1 | 0.5% |
| Tracked non-QA `.py` lines | 63,604 | 63,451 | -153 | 0.2% |

## Clean release binary and WASM bundle sizes

| Artifact | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) |
| --- | ---: | ---: | ---: |
| Baseline `tix` (pre-RCP-11) | not measured | not measured | n/a |
| `/private/tmp/tixqueue.ZvetTdPk/target-rcp11/release/tix` | 30,419,648 | 12,614,081 | n/a |
| `auth_bg.wasm` (from `dashboard-web-wasm.json`) | 123,547 | 55,255 | 46,350 |
| `platform_bg.wasm` (from `dashboard-web-wasm.json`) | 740,603 | 285,630 | 230,401 |

## Before/after latency parity (Python vs. Rust `tix`, 12 scenarios)

| Group | Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `turn-hooks` | SessionStart (claude) | `ok` | 79.17 | 81.63 | 57.32 | 63.92 | 1.38x | 1.28x |
| `turn-hooks` | PreToolUse allow (claude) | `ok` | 64.92 | 68.58 | 29.18 | 35.91 | 2.22x | 1.91x |
| `turn-hooks` | PreToolUse deny obligation (claude) | `ok` | 65.93 | 68.78 | 37.78 | 43.28 | 1.75x | 1.59x |
| `turn-hooks` | PreToolUse allow (codex) | `ok` | 64.94 | 67.49 | 29.50 | 35.81 | 2.20x | 1.88x |
| `turn-hooks` | PreToolUse allow (agy) | `ok` | 64.81 | 71.05 | 29.17 | 40.00 | 2.22x | 1.78x |
| `turn-hooks` | Stop (claude) | `ok` | 98.05 | 101.09 | 54.16 | 59.61 | 1.81x | 1.70x |
| `rcp08-ops` | ci release bump | `ok` | 19.29 | 20.16 | 4.03 | 4.53 | 4.79x | 4.45x |
| `rcp08-ops` | ci bridge beads-digest | `ok` | 23.86 | 26.09 | 4.05 | 4.64 | 5.89x | 5.63x |
| `rcp08-ops` | ci bridge queue-watcher-poll | `ok` | 35.56 | 36.85 | 13.01 | 14.18 | 2.73x | 2.60x |
| `rcp08-ops` | pool roster slots | `ok` | 16.65 | 17.84 | 4.06 | 4.38 | 4.10x | 4.08x |
| `rcp08-ops` | pool scheduler-guard owns | `ok` | 18.64 | 19.31 | 4.04 | 4.43 | 4.61x | 4.36x |
| `rcp08-ops` | ontology batch status | `ok` | 27.42 | 29.22 | 4.02 | 4.39 | 6.82x | 6.65x |

## Observations

The 6 `rcp08-ops` scenarios measure 2.73x to 6.82x p50 speedup on the clean release `tix` binary (4.02 to 13.01 ms Rust versus 16.65 to 35.56 ms Python).
The 6 `turn-hooks` scenarios measure 1.38x to 2.22x p50 on the 29.0 MiB release CLI binary (Rust matches or beats Python in 6/6 scenarios at p50 and 6/6 at p95; compare earlier [turn-hooks.md](turn-hooks.md) at `0865ca94` prior to linking RCP-06 through RCP-13 crates).
Baseline pre-RCP-11 release binary size: not measured (no pre-RCP-11 release binary artifact recorded in-repo).

## Reproduce

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp11_parity.py --tix-bin crates/cli/target/release/tix --update-published
```

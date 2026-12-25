# RCP-11 Parity, Binary-Size, and Python Retirement Benchmark

Commit: `462b77b00206fb68d77f970ac4da6c1953b3de1b`  
Host: `macOS-26.6-arm64-arm-64bit-Mach-O (arm64)`  
Load average (1m / 5m / 15m): `6.84 / 4.83 / 4.55`  
Build mode: `release`  
Generated: `2026-12-25T10:06:53Z`  
Warm rounds per scenario: `30`

## Python footprint (before vs. after RCP-11)

| Metric | Baseline (`08902622`) | After RCP-11 | Delta | Reduction |
| --- | ---: | ---: | ---: | ---: |
| Tracked non-QA `.py` files | 210 | 209 | -1 | 0.5% |
| Tracked non-QA `.py` lines | 63,604 | 63,451 | -153 | 0.2% |

## Clean release binary and WASM bundle sizes

| Artifact | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) |
| --- | ---: | ---: | ---: |
| Baseline `tix` (pre-RCP-11) | not measured | not measured | n/a |
| `/private/tmp/tixqueue.ZvetTdPk/target-rcp11/release/tix` | 30,419,600 | 12,612,915 | n/a |
| `auth_bg.wasm` (from `dashboard-web-wasm.json`) | 123,547 | 55,255 | 46,350 |
| `platform_bg.wasm` (from `dashboard-web-wasm.json`) | 740,603 | 285,630 | 230,401 |

## Before/after latency parity (Python vs. Rust `tix`, 12 scenarios)

| Group | Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `turn-hooks` | SessionStart (claude) | `ok` | 80.17 | 83.09 | 57.57 | 62.68 | 1.39x | 1.33x |
| `turn-hooks` | PreToolUse allow (claude) | `ok` | 66.59 | 69.69 | 29.28 | 35.01 | 2.27x | 1.99x |
| `turn-hooks` | PreToolUse deny obligation (claude) | `ok` | 66.71 | 69.65 | 37.48 | 43.24 | 1.78x | 1.61x |
| `turn-hooks` | PreToolUse allow (codex) | `ok` | 66.00 | 68.46 | 29.63 | 35.73 | 2.23x | 1.92x |
| `turn-hooks` | PreToolUse allow (agy) | `ok` | 65.71 | 67.87 | 29.23 | 36.08 | 2.25x | 1.88x |
| `turn-hooks` | Stop (claude) | `ok` | 99.58 | 102.64 | 54.06 | 60.22 | 1.84x | 1.70x |
| `rcp08-ops` | ci release bump | `ok` | 19.62 | 20.46 | 4.09 | 4.63 | 4.79x | 4.42x |
| `rcp08-ops` | ci bridge beads-digest | `ok` | 24.34 | 25.37 | 4.18 | 4.68 | 5.82x | 5.41x |
| `rcp08-ops` | ci bridge queue-watcher-poll | `ok` | 35.94 | 37.29 | 13.05 | 14.00 | 2.75x | 2.66x |
| `rcp08-ops` | pool roster slots | `ok` | 16.73 | 17.68 | 4.15 | 4.71 | 4.04x | 3.75x |
| `rcp08-ops` | pool scheduler-guard owns | `ok` | 18.96 | 21.60 | 4.09 | 4.69 | 4.64x | 4.61x |
| `rcp08-ops` | ontology batch status | `ok` | 28.18 | 31.97 | 4.11 | 4.44 | 6.85x | 7.20x |

## Observations

The 6 `rcp08-ops` scenarios measure 2.75x to 6.85x p50 speedup on the clean release `tix` binary (4.09 to 13.05 ms Rust versus 16.73 to 35.94 ms Python).
The 6 `turn-hooks` scenarios measure 1.39x to 2.27x p50 on the 29.0 MiB release CLI binary (Rust matches or beats Python in 6/6 scenarios at p50 and 6/6 at p95; compare earlier [turn-hooks.md](turn-hooks.md) at `0865ca94` prior to linking RCP-06 through RCP-13 crates).
Baseline pre-RCP-11 release binary size: not measured (no pre-RCP-11 release binary artifact recorded in-repo).

## Reproduce

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_rcp11_parity.py --tix-bin crates/cli/target/release/tix --update-published
```

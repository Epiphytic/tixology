# Agent-turn hook latency benchmark (Python vs. Rust `tix turn`)

Commit: `bf45ab8effd15008f16da13f4b356f33014d6c30` (dirty working tree)  
Build mode: `release`  
Generated: `2026-12-25T04:31:13Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SessionStart (claude) | `ok` | 86.60 | 89.42 | 91.20 | 96.32 | 0.95x | 0.93x |
| PreToolUse allow (claude) | `ok` | 67.97 | 71.35 | 43.90 | 52.07 | 1.55x | 1.37x |
| PreToolUse deny obligation (claude) | `ok` | 69.54 | 71.43 | 45.59 | 60.95 | 1.53x | 1.17x |
| PreToolUse allow (codex) | `ok` | 70.38 | 80.11 | 51.32 | 53.39 | 1.37x | 1.50x |
| PreToolUse allow (agy) | `ok` | 74.05 | 95.56 | 49.16 | 54.15 | 1.51x | 1.76x |
| Stop (claude) | `ok` | 104.03 | 107.54 | 95.24 | 100.07 | 1.09x | 1.07x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_turn_hooks.py --update-published
```

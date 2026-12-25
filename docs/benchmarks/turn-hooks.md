# Agent-turn hook latency benchmark (Python vs. Rust `tix turn`)

Commit: `4b891018c34908bf53bef7d92e71c664ab39b503`  
Generated: `2026-12-25T04:07:41Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SessionStart (claude) | `ok` | 161.74 | 225.45 | 74.64 | 121.94 | 2.17x | 1.85x |
| PreToolUse allow (claude) | `ok` | 91.84 | 98.74 | 35.20 | 36.99 | 2.61x | 2.67x |
| PreToolUse deny obligation (claude) | `ok` | 91.25 | 93.77 | 42.40 | 45.23 | 2.15x | 2.07x |
| PreToolUse allow (codex) | `ok` | 104.66 | 134.41 | 38.90 | 54.63 | 2.69x | 2.46x |
| PreToolUse allow (agy) | `ok` | 94.86 | 101.29 | 35.87 | 38.86 | 2.64x | 2.61x |
| Stop (claude) | `ok` | 127.14 | 139.83 | 45.42 | 48.27 | 2.80x | 2.90x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_turn_hooks.py --update-published
```

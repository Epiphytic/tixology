# Agent-turn hook latency benchmark (Python vs. Rust `tix turn`)

Commit: `0865ca94612a4c3953841f8270b9869ca36ee018`  
Build mode: `release`  
Generated: `2026-12-25T04:53:40Z`  
Warm rounds per scenario: `30`

| Scenario | Parity | Python p50 (ms) | Python p95 (ms) | Rust p50 (ms) | Rust p95 (ms) | Speedup (p50) | Speedup (p95) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SessionStart (claude) | `ok` | 73.38 | 77.74 | 63.94 | 66.91 | 1.15x | 1.16x |
| PreToolUse allow (claude) | `ok` | 57.83 | 60.61 | 34.37 | 40.78 | 1.68x | 1.49x |
| PreToolUse deny obligation (claude) | `ok` | 58.45 | 61.12 | 42.51 | 49.55 | 1.37x | 1.23x |
| PreToolUse allow (codex) | `ok` | 57.80 | 61.77 | 33.47 | 41.54 | 1.73x | 1.49x |
| PreToolUse allow (agy) | `ok` | 57.87 | 60.00 | 29.39 | 39.50 | 1.97x | 1.52x |
| Stop (claude) | `ok` | 84.44 | 93.19 | 59.06 | 62.40 | 1.43x | 1.49x |

Reproduce with:

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 -B qa/benchmark_turn_hooks.py --update-published
```

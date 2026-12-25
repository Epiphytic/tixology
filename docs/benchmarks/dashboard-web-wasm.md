# Dashboard Web WASM Bundle Size and Load-Time Budgets

Commit: `4bede762affd3d661055d0e3434248524245b654`  
Generated: `2026-12-25T07:48:23Z`  
Host: `macOS-26.6-arm64-arm-64bit-Mach-O` (`arm64`)  
Chrome: `Google Chrome 159.0.8154.113`  
wasm-bindgen: `wasm-bindgen 0.2.130`  
wasm-opt: `wasm-opt version 130`  
Cold deferred runs: `20`  

## Asset Sizes

| Asset | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) | Stage |
| --- | ---: | ---: | ---: | --- |
| `index.html` | 2283 | 991 | 742 | Public shell |
| `dashboard.css` | 1388 | 520 | 397 | Public shell |
| `dashboard.mjs` | 10004 | 2818 | 2416 | Public shell |
| `explorer.mjs` | 6625 | 2220 | 1861 | Public shell |
| `platform.mjs` | 9271 | 2493 | 2126 | Public shell |
| `session.mjs` | 7226 | 1849 | 1620 | Public shell |
| `selection.mjs` | 1229 | 530 | 411 | Public shell |
| `client-worker.mjs` | 7048 | 2036 | 1718 | Authorized startup |
| `auth.js` | 34513 | 6294 | 5496 | Authorized startup |
| `auth_bg.wasm` | 123587 | 55276 | 46385 | Authorized startup |
| `graph.js` | 8617 | 2343 | 2087 | Deferred graph |
| `graph_bg.wasm` | 77022 | 36497 | 31832 | Deferred graph |
| `platform.js` | 17014 | 2569 | 2277 | Deferred platform |
| `platform_bg.wasm` | 739290 | 285333 | 230055 | Deferred platform |

## Brotli Bundle Budgets

| Gate | Measured (bytes) | Budget (bytes) | Result |
| --- | ---: | ---: | --- |
| Public shell | 9573 | 25600 | `pass` |
| Authorized startup JS (`shell + worker + auth.js`) | 16787 | 76800 | `pass` |
| Authorized startup WASM (`auth_bg.wasm`) | 46385 | 51200 | `pass` |
| Deferred platform JS (`platform.js`) | 2277 | 10240 | `pass` |
| Deferred platform WASM (`platform_bg.wasm`) | 230055 | 266240 | `pass` |

## Headless Chrome Load-Time and Call Latency

Pre-demand `platform_bg.wasm` fetch: `0` (verified across `20` cold profiles).

| Measurement | p50 (ms) | p95 (ms) | max (ms) | Budget p95 (ms) | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| Cold deferred `platform_bg.wasm` load + first check | 9.90 | 12.00 | 15.40 | 250.00 | `pass` |
| Warm `validate_central_config` (30 calls) | 0.40 | 0.50 | 0.60 | 25.00 | `pass` |
| Warm `project_central_config` (30 calls) | 0.20 | 0.30 | 0.60 | 25.00 | `pass` |
| Warm `validate_plugin_manifest_toml` (30 calls) | 0.10 | 0.20 | 0.20 | 25.00 | `pass` |
| Warm `project_plugin_registry` (30 calls) | 0.50 | 1.00 | 1.10 | 25.00 | `pass` |
| Warm `validate_plugin_registry_startup` (30 calls) | 0.70 | 0.80 | 0.90 | 25.00 | `pass` |
| Warm `evaluate_path_policy` (30 calls) | 0.00 | 0.10 | 0.10 | 25.00 | `pass` |
| Warm `verify_execution_brief` (30 calls) | 0.00 | 0.10 | 0.10 | 25.00 | `pass` |

## Reproduce

```sh
python3 -B qa/dashboard-web/benchmark_platform_wasm.py --update-published
```

If `wasm-bindgen` on `PATH` does not match `0.2.130`, set `WASM_BINDGEN` to the `0.2.130` executable.

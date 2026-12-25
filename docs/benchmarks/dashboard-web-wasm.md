# Dashboard Web WASM Bundle Size and Load-Time Budgets

Commit: `36d29877075906e616e75941d19229b525f08cb4`  
Generated: `2026-12-25T08:20:12Z`  
Host: `macOS-26.6-arm64-arm-64bit-Mach-O` (`arm64`)  
Chrome: `Google Chrome 159.0.8154.113`  
wasm-bindgen: `wasm-bindgen 0.2.130`  
wasm-opt: `wasm-opt version 130`  
Cold deferred runs: `20`  

## Asset Sizes

| Asset | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) | Stage |
| --- | ---: | ---: | ---: | --- |
| `index.html` | 2283 | 991 | 742 | Public shell |
| `dashboard.css` | 1426 | 536 | 407 | Public shell |
| `dashboard.mjs` | 10004 | 2818 | 2416 | Public shell |
| `explorer.mjs` | 6625 | 2220 | 1861 | Public shell |
| `platform.mjs` | 9271 | 2493 | 2126 | Public shell |
| `session.mjs` | 7226 | 1849 | 1620 | Public shell |
| `selection.mjs` | 1229 | 530 | 411 | Public shell |
| `client-worker.mjs` | 7048 | 2036 | 1718 | Authorized startup |
| `auth.js` | 34513 | 6294 | 5504 | Authorized startup |
| `auth_bg.wasm` | 123547 | 55255 | 46350 | Authorized startup |
| `graph.js` | 8617 | 2343 | 2087 | Deferred graph |
| `graph_bg.wasm` | 76985 | 36474 | 31831 | Deferred graph |
| `platform.js` | 17014 | 2569 | 2277 | Deferred platform |
| `platform_bg.wasm` | 740322 | 285552 | 230219 | Deferred platform |

## Brotli Bundle Budgets

| Gate | Measured (bytes) | Budget (bytes) | Result |
| --- | ---: | ---: | --- |
| Public shell | 9583 | 25600 | `pass` |
| Authorized startup JS (`shell + worker + auth.js`) | 16805 | 76800 | `pass` |
| Authorized startup WASM (`auth_bg.wasm`) | 46350 | 51200 | `pass` |
| Deferred platform JS (`platform.js`) | 2277 | 10240 | `pass` |
| Deferred platform WASM (`platform_bg.wasm`) | 230219 | 266240 | `pass` |

## Headless Chrome Load-Time and Call Latency

Lazy-load (0 pre-demand `platform_bg.wasm` fetches across all non-platform dashboard scenarios) is verified by `qa/dashboard-web/access_hosts.py`; this standalone page measures cold module load and warm operation latency directly.

| Measurement | p50 (ms) | p95 (ms) | max (ms) | Budget p95 (ms) | Result |
| --- | ---: | ---: | ---: | ---: | --- |
| Cold deferred `platform_bg.wasm` load + first check | 9.00 | 9.80 | 11.20 | 250.00 | `pass` |
| Warm `validate_central_config` (30 calls) | 0.30 | 0.60 | 0.60 | 25.00 | `pass` |
| Warm `project_central_config` (30 calls) | 0.20 | 0.30 | 0.30 | 25.00 | `pass` |
| Warm `validate_plugin_manifest_toml` (30 calls) | 0.10 | 0.20 | 0.70 | 25.00 | `pass` |
| Warm `project_plugin_registry` (30 calls) | 0.50 | 0.70 | 0.80 | 25.00 | `pass` |
| Warm `validate_plugin_registry_startup` (30 calls) | 0.80 | 0.90 | 0.90 | 25.00 | `pass` |
| Warm `evaluate_path_policy` (30 calls) | 0.00 | 0.10 | 0.10 | 25.00 | `pass` |
| Warm `verify_execution_brief` (30 calls) | 0.00 | 0.10 | 0.10 | 25.00 | `pass` |

## Reproduce

```sh
python3 -B qa/dashboard-web/benchmark_platform_wasm.py --update-published
```

If `wasm-bindgen` on `PATH` does not match `0.2.130`, set `WASM_BINDGEN` to the `0.2.130` executable.

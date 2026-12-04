# Federated authentication verification and performance

The measurements ran on an arm64 Mac17,7 with an Apple M5 Max, 18 logical CPUs, 64 GiB of memory and macOS 26.6 (25G72). The toolchain was Rust and Cargo 1.96.1, curl 8.7.1, worker-build 0.9.0, Wrangler 4.170.0 and workerd 2026-11-29.

## HTTP workload

`python3 qa/profile.py --federated-only` starts release native SQLite and local Workerd servers with independent disposable project state, pinned verification keys and issuer-controlled group fixtures. Each mechanism performs one initial GET and 10,000 warm GETs against the same task, in 50 batches of 200 transfers. Curl reuses connections within a batch and times each transfer after credentials are prepared. NIP-98 uses a direct read grant. The OIDC and JWT-SVID requests exercise a pool grant. The DPoP workload signs a fresh proof for each GET. Each federated mechanism then presents the second pinned signing key across 100 concurrent transfers that share the same principal. The burst includes connection and request queueing time. The pinned profiles have no configured upstream trust source. The initial, warm and burst values are end-to-end HTTP timings that include each grant and audit path. The harness runs the rows in table order on each host.

| Host | Credential | First GET (ms) | Warm p50 (ms) | Warm p95 (ms) | Rotated-key burst p50 (ms) | Rotated-key burst p95 (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Native SQLite | NIP-98 | 1.859 | 0.978 | 1.930 | | |
| Native SQLite | OIDC bearer | 2.118 | 0.834 | 1.258 | 52.901 | 125.990 |
| Native SQLite | OIDC DPoP | 1.811 | 1.448 | 2.424 | 59.345 | 160.855 |
| Native SQLite | JWT-SVID | 2.383 | 1.388 | 2.832 | 71.054 | 213.496 |
| Local Workerd | NIP-98 | 3.005 | 2.442 | 5.104 | | |
| Local Workerd | OIDC bearer | 11.950 | 5.575 | 13.317 | 273.620 | 273.844 |
| Local Workerd | OIDC DPoP | 30.292 | 5.663 | 10.395 | 301.448 | 301.652 |
| Local Workerd | JWT-SVID | 15.392 | 4.666 | 12.655 | 372.424 | 374.174 |

Native server RSS was 3,808 KiB before the workload and 24,208 KiB afterward. Local Workerd RSS was 204,496 KiB before the workload and 866,032 KiB afterward, summed across the harness's Workerd descendant processes. These endpoint samples describe local process RSS for the full benchmark sequence.

## Native HTTPS trust and workload certificates

```sh
cargo test --offline --locked --release --manifest-path crates/native/Cargo.toml \
  remote_https_refresh_coalesces_rotation_and_separates_keys -- --nocapture

TIXOLOGY_PROFILE_X509=1 cargo test --offline --locked --release \
  --manifest-path crates/native/Cargo.toml --test http \
  x509_listener_requires_peer_proof_and_consumes_each_mutation_once -- --nocapture
```

- A mock HTTPS JWT-SVID bundle source with a 25 ms response delay took 28.115 ms for cold trust resolution with one fetch. The 100-client signing-key rotation took 27.313 ms with one fetch. The 10,000 warm cache resolutions made zero upstream fetches.
- A native mTLS connection performed 10,000 warm GETs with a locally issued and renewed X.509-SVID. Over one reused TLS connection, p50 was 0.492 ms and p95 was 0.729 ms. Native process RSS was 9,920 KiB at the end of that test.
- The project pool lookup test measured four SQL statements and 357 SQLite VM steps for one exact OIDC group. Adding 10,000 unrelated bindings changed the result to four statements and 358 VM steps. The command was `cargo test --locked --manifest-path crates/domain/Cargo.toml --test authority pool_membership_is_exact_bounded_and_project_local -- --nocapture`.

## Worker trust refresh

The two-isolate Workerd test uses a shared Durable Object and a controlled HTTPS bundle response with 25 ms of simulated upstream delay. The cold request took 55.56 ms and fetched the bundle once. The 100-client rotation took 226.77 ms and fetched the replacement bundle once. The next 100 warm requests made zero upstream fetches. Run `python3 crates/worker/tests/local.py` to build the fixture and repeat the test.

## Release artifact size

Build the base revision `737e4e8` (PR #19) with `cargo build --release --locked --manifest-path crates/cli/Cargo.toml` and `worker-build --release --locked` from `crates/worker`. Pass the baseline CLI executable and Worker build directory to the federated profile.

```sh
python3 qa/profile.py --federated-only \
  --baseline-cli "$BASELINE_CHECKOUT/crates/cli/target/release/tixology" \
  --baseline-worker "$BASELINE_CHECKOUT/crates/worker/build"
```

| Artifact | Baseline (bytes) | Federated build (bytes) | Delta (bytes) |
| --- | ---: | ---: | ---: |
| Native release CLI | 5,678,720 | 8,765,120 | +3,086,400 |
| Worker gzip module sum | 807,633 | 900,842 | +93,209 |

The Worker total is the sum of independently gzipped `index.js`, `index_bg.wasm`, and `worker/shim.mjs` with zeroed gzip timestamps.

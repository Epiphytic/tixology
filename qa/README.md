# HTTP conformance

Run `python3 qa/run.py` from the repository root. It starts the native service and Wrangler on loopback with separate temporary project stores and runs the same Rust assertions against each. The fixture covers creation, retrieval, project isolation, path conflicts, validation, and absence of a partial write after a conflict. Both runtimes stop when the fixture exits.

To exercise an already-running disposable server, set `TIXOLOGY_TEST_URL` to its origin and run `cargo test --manifest-path qa/Cargo.toml --locked`. Each invocation writes new test projects.

The root schema tests require a sqlite3 executable with FTS5. Install the Rust wasm32-unknown-unknown target and worker-build 0.9.0, and provide Node.js with npx and Python 3. Run all phase 1 checks from the repository root:

```sh
cargo test --locked
cargo test --locked --manifest-path crates/native/Cargo.toml
cargo clippy --locked --manifest-path crates/worker/Cargo.toml --target wasm32-unknown-unknown --all-features -- -D warnings
python3 crates/worker/tests/local.py
python3 qa/run.py
```

To measure the compressed release Worker including its JavaScript shim, run the following from crates/worker:

```sh
npx --yes wrangler@4.170.0 deploy --dry-run --outdir build/release
```

With the reverse-edge index included, Wrangler reported 437.99 KiB raw and 163.91 KiB gzipped. The test-only storage probe is excluded from this measurement.

Run `python3 qa/profile.py --samples 100` to time authenticated node creation and retrieval. Each host uses a fresh project, a release build, one warm-up pair, and a reused loopback HTTP connection. The timer starts after signing and stops after reading the response bytes. It includes signature verification, grant checks, and storage. Worker measurements also include Wrangler's local proxy.

On macOS 26.6 arm64, the phase 2 authenticated fixture over 100 pairs measured the following HTTP latencies. Repeat the command above for a current comparison.

| Runtime | POST p50 / p95 | GET p50 / p95 |
| --- | --- | --- |
| Native release | 0.776 / 0.909 ms | 0.449 / 0.518 ms |
| Local workerd release | 2.328 / 2.763 ms | 2.061 / 2.857 ms |

For the task loop, use `python3 qa/profile.py --samples 100 --tasks`. This seeds 101 tasks with distinct ordered paths, verifies the claim order, renews and completes each lease, and reports each operation separately. The first claim, renewal, and completion serve as warm-up.

On the phase 3 release build (macOS 26.6 arm64), draining the ordered 101-task fixture produced the following measurements over 100 timed requests per operation:

| Operation | Native p50 / p95 | Local workerd p50 / p95 |
| --- | --- | --- |
| Claim next | 0.847 / 0.966 ms | 2.181 / 2.717 ms |
| Heartbeat | 0.722 / 0.861 ms | 2.013 / 2.722 ms |
| Complete | 0.812 / 0.941 ms | 2.115 / 2.549 ms |

The domain test `claim_next_queue_uses_the_granted_path_range` also counts SQLite VM instructions to detect queue scans across unrelated branches. It exercises separate read and claim grants.

For export latency, run `python3 qa/profile.py --samples 100 --exports`. Exporting the same 101 readable nodes produced the following uncompressed sizes and p95 times on macOS 26.6 arm64. Each format was requested 100 times after warm-up on each local host.

| Format | Bytes | Native p95 | Local workerd p95 |
| --- | ---: | ---: | ---: |
| JSON-LD | 82,794 | 0.972 ms | 3.564 ms |
| YAML | 8,607 | 0.721 ms | 2.873 ms |
| Turtle | 71,293 | 0.767 ms | 2.850 ms |

For project memory, use `python3 qa/profile.py --samples 100 --memory`. On macOS 26.6 arm64, with 101 specifications and 101 ADRs on one specification, the 100 warmed single-result requests measured:

| Operation | Native p50 / p95 (ms) | Local workerd p50 / p95 (ms) |
| --- | ---: | ---: |
| Search | 0.616 / 0.751 | 2.193 / 2.770 |
| Timeline | 0.598 / 0.695 | 2.256 / 3.090 |
| Subtree with one history record | 0.705 / 0.820 | 2.866 / 3.647 |

The Rust benchmark includes work inside FTS5. Run `cargo test --release --manifest-path crates/domain/Cargo.toml project_search_wall_time -- --ignored --nocapture`. With 100,000 readable nonmatches, exact ancestor terms brought the median one-hit search from 3,841 µs to 56 µs over 200 warmed samples. With 100,000 hidden matches, the same search measured 61 µs.

Use `python3 qa/profile.py --samples 100 --watches` to measure a signed write through delivery to all 16 open sockets. Signing and connection setup precede timing. After one warm-up, 100 changes on macOS 26.6 arm64 measured native p50/p95 of 1.361/1.493 ms and local workerd 3.253/4.161 ms. The original native implementation opened one SQLite connection per delivered event and measured 15.167/21.916 ms in the same fixture. Each socket now reuses a connection and obtains a fresh read snapshot for each delivery.

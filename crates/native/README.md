# Native SQLite server

From the repository root, run:

```sh
cargo run --locked --manifest-path crates/native/Cargo.toml -- --db-dir ./tixology-data --port 8787
```

Both flags are optional and their values above are the defaults. Use `--port 0` to ask the OS for a free port. The server writes its listening address to stdout on startup. It binds to IPv4 loopback and the phase 1 endpoints are unauthenticated.

```sh
curl -i -X POST http://127.0.0.1:8787/projects/demo/nodes \
  -H 'Content-Type: application/json' \
  -d '{"id":"n1","path":"/task/parser/","title":"Café parser"}'
curl -i http://127.0.0.1:8787/projects/demo/nodes/n1
```

A successful POST returns 201 and a successful GET returns 200, both with the node JSON. Invalid input returns 400, a missing node returns 404, and a duplicate ID or path returns 409.

Each project uses one SQLite file named for the lowercase SHA-256 digest of its case-sensitive project ID. The server applies the shared v1 schema and records `user_version` in the same transaction on first access to a new database. Reuse the database directory when restarting the server.

## Verification

```sh
cargo test --locked --manifest-path crates/native/Cargo.toml -- --nocapture
```

The HTTP tests start real server processes on ephemeral loopback ports. They exercise node persistence across process restart, per-project isolation, duplicate and invalid requests, and migration rollback. SQLite probes cover foreign keys, FTS5 with the Unicode tokenizer, STRICT tables, RETURNING, and JSON.

## Baseline

```sh
cargo build --locked --release --manifest-path crates/native/Cargo.toml
python3 crates/native/scripts/baseline.py
```

The script starts the release build with a temporary database directory, reads idle RSS with `ps` before the first request, and measures startup through publication of the listening address. It times the first POST including SQLite migration, then reports 100 sequential POST/GET pairs over a warm loopback HTTP connection.

On macOS 26.6 arm64 (Apple M5 Max, Rust 1.96.1, bundled SQLite 3.53.2), two runs measured:

| Measurement | Run 1 | Run 2 |
| --- | ---: | ---: |
| Release binary | 3,021,824 bytes | 3,021,824 bytes |
| Idle RSS | 2,320 KiB | 2,320 KiB |
| Startup | 6.216 ms | 2.632 ms |
| First POST including migration | 5.276 ms | 2.471 ms |
| Warm POST, p50 / p95 | 0.317 / 0.408 ms | 0.320 / 0.411 ms |
| Warm GET, p50 / p95 | 0.147 / 0.186 ms | 0.147 / 0.187 ms |

For a sampling profile on macOS, run the following after the release build.

```sh
python3 crates/native/scripts/baseline.py --profile-output /tmp/tixology.sample.txt --samples 10000
```

With the reverse-edge index included, 10,000 write/read pairs measured POST p50/p95 of 0.347/0.438 ms and GET p50/p95 of 0.146/0.184 ms on the same machine. The stripped binary was 3,021,808 bytes, with 2,320 KiB idle RSS. In the two-second profile, the most frequent leaf frames were event-loop and condition-variable waits. File operations included 311 samples in fsync and 218 in open. These are wall-clock stack samples across threads under a single-client workload.

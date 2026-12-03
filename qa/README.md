# HTTP conformance

Run `python3 qa/run.py` from the repository root. It starts the native service and Wrangler on loopback with separate temporary project stores and runs the same Rust assertions against each. The fixture covers creation, retrieval, project isolation, path conflicts, validation, and absence of a partial write after a conflict. Both runtimes stop when the fixture exits.

To exercise an already-running disposable server, set `TIXOLOGY_TEST_URL` to its origin and run `cargo test --manifest-path qa/Cargo.toml --locked`. Each invocation writes new test projects.

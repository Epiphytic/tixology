# Ticket archive object adapter

The crate provides a native decoder for recovery and a WebAssembly adapter
for an R2 bucket binding. The caller supplies separate encryption and naming
keys and an explicit key version. Retain both keys for each version present
in a recovery manifest. Load the keys from separate custody and load the
record and object reference from a trusted manifest before opening an object.

The format stores one version byte, 24 random nonce bytes, and an
XChaCha20-Poly1305 ciphertext and 16-byte tag. The associated data includes
the format, project, ticket ID, revision, SHA-256 payload digest and key
version. An HMAC-SHA256 over that same binding determines the opaque object
name. The adapter confirms conditional creation with authenticated readback
before returning a reference that can be committed. A retry keeps the
existing ciphertext. An invalid or missing object fails verification.

The caller owns policy, authorization, manifest integrity, storage retention,
key selection and the SQLite transaction. The crate does not register a
Worker route or a bucket. Verify behavior against the intended deployed
binding before allowing production compaction. If an object is corrupt, retain it
for diagnosis. For a still-hot record, stage and verify a replacement under
a new authorized key version before changing the manifest. Recovery of an
already-cold record requires a verified backup of the original payload.

## Local verification

Run from the repository root. Use wasm-bindgen CLI 0.2.130 and pass the path
to Miniflare 5.20261129.0-beta as `MINIFLARE_DIR`.

```sh
cargo test --locked --manifest-path crates/ticket-archive/Cargo.toml
scratch=$(mktemp -d)
trap 'rm -r "$scratch"' EXIT
CARGO_TARGET_DIR="$scratch/target" cargo build --locked \
  --manifest-path crates/ticket-archive/Cargo.toml \
  --target wasm32-unknown-unknown --features worker --example workerd_archive
wasm-bindgen --target web --no-typescript --out-name archive --out-dir "$scratch/bundle" \
  "$scratch/target/wasm32-unknown-unknown/debug/examples/workerd_archive.wasm"
node crates/ticket-archive/tests/workerd.mjs "$MINIFLARE_DIR" "$scratch/bundle"
```

The example runs only in the test harness. It exercises the compiled Rust
adapter against a disposable local R2 binding and deliberately corrupts a
fixture object to check that a retry fails closed.

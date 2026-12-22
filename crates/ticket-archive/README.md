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

## Rotation and offline recovery

Generate independent encryption and naming keys for each approved version.
Back up both in separate custody from the bucket, manifest and live writer.
`ArchiveKeys::from_readers` accepts one raw 32-byte key per secret stream.
Open those streams through the operator's secret provider. Keep key bytes
out of command arguments, logs, manifest files and environment dumps. Key
input errors omit provider details.

Construct `ArchiveKeyRing::new(Some(active_version), keys)` with the
approved write key and any historical keys required for reads. The writer
uses the one explicitly selected version. A read chooses only the exact
version in the trusted reference. A missing version returns `MissingKey`.
Wrong key material, tampered ciphertext and mismatched metadata return
`Integrity`. The adapter searches no other versions. Duplicate versions
fail at construction. Use `ArchiveBucket::with_key_ring` for live R2
access and staged readback.

An offline recovery process can build `ArchiveKeyRing::new(None, keys)`
from the backed-up secret streams after loss of the live writer or its
key configuration. Supply the trusted original `ArchiveRecord` and
`ObjectReference`, then pass a local encrypted backup object as a reader
to `recover`. It bounds input and returns bytes only after authenticating
the whole object and checking the expected digest. This process needs
no bucket access and has no active write key. Retain the original
ciphertext and manifest while diagnosing recovery failures.

Test restored output before retiring any version still referenced in a
manifest. The caller controls secret custody, updates the authoritative
active version and keeps the manifest independently trusted. The
adapter never rewrites an older object during rotation.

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

The rotation test stores and reads both versions. It then discards the
writer, checks failure with a missing or wrong key, and restores with
keys loaded from separate fixture streams. The native profile is available
with `cargo test --locked --release --manifest-path crates/ticket-archive/Cargo.toml --test envelope profile_rotated_recovery -- --ignored --nocapture`.
On macOS arm64 the profile sealed and then recovered 32 objects of 4 KiB
across two versions, totaling 132,384 encrypted bytes. Sealing took
0.98 ms and offline recovery took 0.47 ms. These are local in-memory
measurements with synthetic inputs and exclude filesystem and R2 latency.

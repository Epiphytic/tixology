#!/usr/bin/env bash
# Run from a trusted checkout on Apple Silicon with Rust's aarch64 Linux musl target.
set -euo pipefail
umask 077
out=${1:?supply a new private output directory}
mkdir -m 700 "$out"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export ZIG_LOCAL_CACHE_DIR="$scratch/local" ZIG_GLOBAL_CACHE_DIR="$scratch/global"
zig=$(uv run --with ziglang==0.14.1 python -c 'import ziglang, pathlib;print(pathlib.Path(ziglang.__file__).parent / "zig")')
export ELASTIC_ZIG="$zig"
cat > "$scratch/cc" <<'WRAPPER'
#!/bin/bash
exec "$ELASTIC_ZIG" cc -target aarch64-linux-musl "${@/--target=aarch64-unknown-linux-musl/--target=aarch64-linux-musl}"
WRAPPER
cat > "$scratch/ar" <<'WRAPPER'
#!/bin/bash
exec "$ELASTIC_ZIG" ar "$@"
WRAPPER
chmod 700 "$scratch/cc" "$scratch/ar"
export CC_aarch64_unknown_linux_musl="$scratch/cc" AR_aarch64_unknown_linux_musl="$scratch/ar"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc --print sysroot)/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
target=aarch64-unknown-linux-musl
cargo build --locked --release --manifest-path crates/agent-transport/Cargo.toml --target "$target" --example warm_probe
cargo build --locked --release --manifest-path crates/agent-bootstrap/Cargo.toml --target "$target" --bin tix-agent-bootstrap
cargo build --locked --release --manifest-path crates/agent-bootstrap/Cargo.toml --bin tix-agent-bootstrap
python3 -B qa/elastic_image.py "$out" \
  "crates/agent-transport/target/$target/release/examples/warm_probe" \
  "crates/agent-bootstrap/target/$target/release/tix-agent-bootstrap" \
  crates/agent-bootstrap/target/release/tix-agent-bootstrap
shasum -a 256 "$out/manifest.json"

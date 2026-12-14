#!/usr/bin/env bash
# Source inside the build step so toolchains are independent on shared runners.
rust_home=$(mktemp -d "$RUNNER_TEMP/rust.XXXXXXXX")
trap 'rm -rf "$rust_home"' EXIT
export CARGO_HOME="$rust_home/cargo" RUSTUP_HOME="$rust_home/rustup"
export PATH="$CARGO_HOME/bin:$PATH"
curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 15 --retry 6 --retry-max-time 180 https://sh.rustup.rs -o "$rust_home/install.sh"
sh "$rust_home/install.sh" -y --profile minimal --no-modify-path --default-toolchain 1.100.1

#!/usr/bin/env bash
# Run inside a disposable Linux Secret Service. Preserve only build-tool settings.
set -euo pipefail
cli=$(realpath "${1:?supply the tix binary}")
server=$(realpath "${2:?supply the native server binary}")
shift 2
if (($# == 0)); then set -- native worker; fi
fixture=$(realpath "$(dirname "$0")/ordinary_handoff.py")
private_dir=$(mktemp -d)
trap 'rm -rf -- "$private_dir"' EXIT
mkdir -m 700 "$private_dir/run"
# One local host serves all Rust tests. Match the release suite's concurrency.
env -i RUST_TEST_THREADS=2 PATH="$PATH" HOME="$private_dir" XDG_RUNTIME_DIR="$private_dir/run" \
  RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$private_dir/target}" TIX_QA_PRIVATE_SESSION=1 \
  dbus-run-session -- bash -seu -- "$cli" "$server" "$fixture" "$@" <<'SESSION'
set -o pipefail
cli=$1 server=$2 fixture=$3
shift 3
printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null
printf '%064d\n' 1 | "$cli" --profile fixture key import >/dev/null
for host do
    python3 "$fixture" "$host" --cli "$cli" --native-server "$server"
done
SESSION

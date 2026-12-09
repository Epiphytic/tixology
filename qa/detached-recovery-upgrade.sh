#!/usr/bin/env bash
# Start a private Linux Secret Service for one fixture run.
set -euo pipefail
if [[ $(uname -s) != Linux ]]; then
  printf '%s\n' 'Run this fixture in a disposable Linux Secret Service session.' >&2
  exit 2
fi
fixture=$(realpath "$(dirname "$0")/detached_recovery_upgrade.py")
private_dir=$(mktemp -d)
trap 'rm -rf -- "$private_dir"' EXIT
mkdir -m 700 "$private_dir/run"
env -i PATH="$PATH" HOME="$private_dir" XDG_RUNTIME_DIR="$private_dir/run" \
  RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
  PYTHONDONTWRITEBYTECODE=1 TIX_QA_PRIVATE_SESSION=1 \
  dbus-run-session -- bash -seu -- "$fixture" "$@" <<'SESSION'
set -o pipefail
printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null
python3 "$@"
SESSION

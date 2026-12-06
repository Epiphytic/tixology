#!/usr/bin/env bash
# Exercise the Linux CLI against a fresh, disposable Secret Service.
set -euo pipefail
cli=$(realpath "${1:?supply the path to the release tixology binary}")
server=$(realpath "${2:?supply the path to the tixology-native binary}")
fixture=$(realpath "$(dirname "$0")/credential_gc.py")
private_dir=$(mktemp -d)
trap 'rm -rf -- "$private_dir"' EXIT
mkdir -m 700 "$private_dir/run"
env -i PATH="$PATH" HOME="$private_dir" XDG_RUNTIME_DIR="$private_dir/run" \
  dbus-run-session -- bash -seu -- "$cli" "$server" "$fixture" <<'SESSION'
set -o pipefail
cli=$1
server=$2
printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null
operator=$("$cli" --profile demo key generate)
test "$("$cli" --profile demo pubkey)" = "$operator"
if "$cli" --profile demo key generate >/dev/null 2>&1; then exit 1; fi
test "$("$cli" --profile demo pubkey)" = "$operator"
imported=$(printf '%064d\n' 1 | "$cli" --profile fixture key import)
test "$imported" = 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798

for worker in 1 2; do
  ("$cli" --profile race key generate >"$HOME/out-$worker" 2>/dev/null && touch "$HOME/winner-$worker") &
done
wait
test "$(find "$HOME" -maxdepth 1 -name 'winner-*' | wc -l)" -eq 1
test "$("$cli" --profile race pubkey)" = "$(cat "$HOME"/out-*)"

TIXOLOGY_OPERATOR="$operator" "$server" --db-dir "$HOME/db" --port 0 >"$HOME/server.log" 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true' EXIT
for ((attempt=0; attempt<100; attempt++)); do
  grep -q '127\.0\.0\.1:[0-9]' "$HOME/server.log" && break
  sleep .05
done
TIXOLOGY_ORIGIN="http://$(grep -Eo '127\.0\.0\.1:[0-9]+' "$HOME/server.log" | head -1)"
export TIXOLOGY_ORIGIN TIXOLOGY_PROJECT=keystore-check
"$cli" --profile demo bootstrap >/dev/null
printf '{"id":"one","path":"/task/one/","title":"Keyring smoke test"}' |
  "$cli" --profile demo request POST /nodes --json - >/dev/null
"$cli" --profile demo read one | grep -q 'Keyring smoke test'

# Remove access to Secret Service after preflight. Each subsequent operation
# uses a fresh CLI process, including the claim lease used for completion.
"$cli" --profile demo session run -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent \
  bash -eu -c '
    cli=$1
    binding="$HOME/session-binding.json"
    "$cli" pubkey >/dev/null
    "$cli" read one >/dev/null
    "$cli" claim-next --turn-binding "$binding" >/dev/null
  ' _ "$cli"
# A new broker reacquires the same agent's claimed ticket after the first
# broker (and its in-memory lease) exits.
"$cli" --profile demo session run -- env DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent \
  bash -eu -c '
    cli=$1
    binding="$HOME/resumed-session-binding.json"
    "$cli" claim-next --turn-binding "$binding" |
      python3 -c "import json,sys; assert json.load(sys.stdin)[\"resumed\"]"
    export TIXOLOGY_TURN_BINDING="$binding"
    "$cli" heartbeat one --lease-seconds 300 >/dev/null
    "$cli" comment one "Verified in a signing session." >/dev/null
    "$cli" complete one >/dev/null
    "$cli" status one | python3 -c "import json,sys; assert json.load(sys.stdin)[\"status\"] == \"completed\""
  ' _ "$cli"

export TIXOLOGY_PROJECT=credential-gc
"$cli" --profile demo bootstrap >/dev/null
TIX_QA_PRIVATE_SESSION=1 python3 "$3" "$cli" "$server"
python3 "$(dirname "$3")/oidc_session.py" "$cli" "$server"
TIX_QA_PRIVATE_SESSION=1 python3 "$(dirname "$3")/worktree_identities.py" "$cli" native --native-server "$server"

python3 - "$cli" <<'PY'
import os
import statistics
import subprocess
import sys
import time

for label, args, env in [
    ("Secret Service", ["--profile", "fixture"], os.environ),
    ("environment key", [], dict(os.environ, TIXOLOGY_SECRET_KEY=f"{1:064x}")),
]:
    timings = []
    for _ in range(30):
        start = time.perf_counter()
        subprocess.run([sys.argv[1], *args, "pubkey"], env=env, check=True, stdout=subprocess.DEVNULL)
        timings.append((time.perf_counter() - start) * 1000)
    print(f"{label}, 30 CLI processes, median {statistics.median(timings):.2f} ms")
PY
SESSION

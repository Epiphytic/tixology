#!/usr/bin/env bash
# Verify setup and interrupted-deploy retries using a private Linux credential store.
set -euo pipefail
cli=$(realpath "${1:?supply the tixology CLI path}")
server=$(realpath "${2:?supply the tixology-native binary path}")
wrapper=$(realpath "$(dirname "$0")/../deploy/cloudflare/deploy.sh")
home=$(mktemp -d)
trap 'rm -rf -- "$home"' EXIT
mkdir -m 700 "$home/run"
env -i PATH="$PATH" HOME="$home" XDG_RUNTIME_DIR="$home/run" \
  dbus-run-session -- bash -seu -- "$cli" "$wrapper" "$server" <<'SESSION'
set -o pipefail
cli=$1
mkdir -p "$HOME/checkout/deploy/cloudflare" "$HOME/checkout/crates/worker" "$HOME/bin"
cp "$2" "$HOME/checkout/deploy/cloudflare/"
cd "$HOME/checkout"
printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null
# These stand-ins allow a plan. Any attempted apply is a test failure.
printf '#!/bin/sh\nexit 0\n' > "$HOME/bin/worker-build"
mkdir -p qa/dashboard-web
printf 'exit 0\n' > qa/dashboard-web/build.sh
printf 'import sys\nopen(sys.argv[2], "w").close()\n' > deploy/cloudflare/bundle_dashboard.py
for tool in wasm-bindgen wasm-opt brotli; do
    printf '#!/bin/sh\necho wasm-bindgen 0.2.130\n' > "$HOME/bin/$tool"
done
cat > "$HOME/bin/terraform" <<'TF'
#!/bin/sh
printf '%s\n' "$1" >> "$HOME/terraform-calls"
case "$1" in init|plan) exit 0 ;; *) exit 1 ;; esac
TF
chmod +x "$HOME/bin/"*
export PATH="$HOME/bin:$PATH"
export CLOUDFLARE_API_TOKEN=fixture
export HTTPS_PROXY=http://127.0.0.1:1
for site in dev prod team-qa; do
    if printf 'no\n' | "$cli" setup "$site" --url "https://$site.example.invalid" \
      --account-id aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --zone-id bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; then
        echo "Expected setup to stop after the declined plan" >&2
        exit 1
    fi
    prefix=$(printf '%s' "$site" | tr 'a-z-' 'A-Z_')
    cold=$("$cli" --profile "$site-cold" pubkey)
    working=$("$cli" --site "$site" pubkey)
    test "$cold" != "$working"
    grep -Fxq "${prefix}_COLD_ROOT=$cold" .env
    grep -Fxq "${prefix}_EPOCH_PUBLIC_KEY=$working" .env
done
test "$(stat -c %a .env)" = 600
cp .env "$HOME/settings.before"
if printf 'no\n' | "$cli" setup dev; then exit 1; fi
cmp .env "$HOME/settings.before"
test "$(grep -c '^plan$' "$HOME/terraform-calls")" = 4
test "$(grep -c '^apply$' "$HOME/terraform-calls")" = 0
cold=$("$cli" --profile dev-cold pubkey)
epoch=$("$cli" --site dev pubkey)
TIXOLOGY_COLD_ROOT="$cold" "$3" --db-dir "$HOME/db" --port 0 >"$HOME/server.log" 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true' EXIT
for ((attempt=0; attempt<100; attempt++)); do
    grep -q '127\.0\.0\.1:[0-9]' "$HOME/server.log" && break
    sleep .05
done
TIXOLOGY_ORIGIN="http://$(grep -Eo '127\.0\.0\.1:[0-9]+' "$HOME/server.log" | head -1)"
export TIXOLOGY_ORIGIN TIXOLOGY_PROJECT=setup-check
"$cli" --profile dev-cold authority epoch initial "$epoch" >/dev/null
"$cli" --profile dev-epoch bootstrap >/dev/null
"$cli" --profile dev-epoch ready >/dev/null
"$cli" --profile dev-cold authority revoke "$epoch" >/dev/null
if "$cli" --profile dev-epoch ready >/dev/null 2>&1; then exit 1; fi
echo 'Verified six native keys, three site profiles, a setup retry, and signed cold/epoch operations.'
SESSION

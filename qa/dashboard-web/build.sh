#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
manifest="$root/crates/dashboard-web/Cargo.toml"
out=$(cd "$1" && pwd)
target=${CARGO_TARGET_DIR:-"$root/crates/dashboard-web/target"}
if [[ $target != /* ]]; then target="$PWD/$target"; fi
export CARGO_TARGET_DIR="$target"

build() {
    local feature=$1 name=$2
    cargo build --locked --manifest-path "$manifest" --release --target wasm32-unknown-unknown --no-default-features --features "$feature"
    "${WASM_BINDGEN:-wasm-bindgen}" --target web --no-typescript --out-dir "$out" --out-name "$name" \
        "$target/wasm32-unknown-unknown/release/tixology_dashboard_web.wasm"
    wasm-opt -Oz --all-features "$out/${name}_bg.wasm" -o "$out/${name}_bg.opt.wasm"
    mv "$out/${name}_bg.opt.wasm" "$out/${name}_bg.wasm"
}

build auth auth
build graph graph
build platform platform
build status status
cp "$root/crates/dashboard-web/browser/"{index.html,dashboard.css,dashboard.mjs,explorer.mjs,platform.mjs,status.mjs,session.mjs,selection.mjs,client-worker.mjs} "$out/"
if [[ ${TIX_DASHBOARD_SYNTHETIC_VECTOR:-0} == 1 ]]; then
    build fixture fixture
fi

# Count compressed code by startup stage. The fixture shim is not shipped.
compressed() { brotli -q 11 -c "$1" | wc -c | tr -d " "; }
shell=$(( $(compressed "$out/explorer.mjs") + $(compressed "$out/platform.mjs") + $(compressed "$out/status.mjs") + $(compressed "$out/index.html") + $(compressed "$out/dashboard.css") + $(compressed "$out/dashboard.mjs") + $(compressed "$out/session.mjs") + $(compressed "$out/selection.mjs") ))
worker=$(compressed "$out/client-worker.mjs")
auth_js=$(compressed "$out/auth.js")
auth_wasm=$(compressed "$out/auth_bg.wasm")
graph_js=$(compressed "$out/graph.js")
graph_wasm=$(compressed "$out/graph_bg.wasm")
platform_js=$(compressed "$out/platform.js")
platform_wasm=$(compressed "$out/platform_bg.wasm")
status_js=$(compressed "$out/status.js")
status_wasm=$(compressed "$out/status_bg.wasm")
printf 'Brotli bytes: shell=%s worker=%s auth-js=%s auth-wasm=%s graph-js=%s graph-wasm=%s platform-js=%s platform-wasm=%s status-js=%s status-wasm=%s\n' \
    "$shell" "$worker" "$auth_js" "$auth_wasm" "$graph_js" "$graph_wasm" "$platform_js" "$platform_wasm" "$status_js" "$status_wasm"
test "$shell" -le "$((25 * 1024))"
test "$((shell + worker + auth_js))" -le "$((75 * 1024))"
test "$auth_wasm" -le "$((50 * 1024))"
test "$platform_js" -le "$((10 * 1024))"
test "$platform_wasm" -le "$((260 * 1024))"
test "$status_js" -le "$((10 * 1024))"
test "$status_wasm" -le "$((60 * 1024))"

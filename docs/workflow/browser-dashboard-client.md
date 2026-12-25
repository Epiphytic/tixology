# Portable browser dashboard client

The native CLI and browser share canonical request construction and Nostr
signing in `tixology-identity`. The browser calls the same BIP-340 code as the
CLI. It signs the HTTP method, canonical URL, fresh nonce, and exact body
digest. The browser obtains its origin from the same-origin dedicated worker.
The browser appends the validated operation path to the browser-provided
origin. The native CLI normalizes its configured public origin before
appending the same path. The parity fixtures compare the signed bytes.

The worker accepts only named operations. It cannot sign an arbitrary
request or disclose an authorization header to its caller.

| Operation | Method and route under `/projects/{project}` |
| --- | --- |
| Read a task | `GET /nodes/{id}` |
| List readable tasks under a branch | `POST /tasks/list` |
| Review an invitation | `POST /dashboard/invitations/preview` |
| Verify current access | `POST /dashboard/access` |
| Read bounded dashboard rows | `POST /dashboard/read` |
| Pair an invitation | `POST /dashboard/invitations/pair` |
| Read a pairing receipt | `POST /dashboard/invitations/receipt` |

The server remains responsible for authorization and data visibility. The
browser request builder rejects invalid IDs, task paths, list limits and
invitation fields. The browser does not follow redirects for signed requests.
It requests no ambient credentials and no reusable private response cache.
The worker rejects a response above 64 KiB and discards an error body.

## Key handling

The Rust Wasm module manages key creation and storage. A private secp256k1
scalar is encrypted with Web Crypto AES-GCM using a nonexportable wrapping
key. Rust reads and writes the wrapped key record in the worker's IndexedDB.
The module waits for the store transaction to commit before it uses a new
key. If a different tab commits a key first, it reads the committed key.
The record is bound to the current origin. The worker returns public
identity metadata, lifecycle state and recovery guidance. The browser
interface limits signing to the typed operations.

Web Crypto receives a transient buffer through its browser bindings. This
design does not protect a key from compromised code on the trusted origin.
Rust clears its temporary secret buffers and the transient decryption view.
The browser controls the lifetime of copies used internally by Web Crypto.
The module never transfers a key, encrypted storage record, or signature in
a message to the page.

The pairing operations use the signed invitation contract. The viewer uses
the separate dashboard access and scoped row routes. The portable signer
fixtures also exercise the original task and list routes.

## Browser identity lifecycle

Use the worker's `open` action at startup. It returns the full public
key as the device fingerprint when an enrolled key is available. Display
that fingerprint to the operator for comparison at approval. If the
worker reports `missing`, show the enrollment guidance. Use `enroll`
only when the user explicitly starts pairing. A fresh profile or cleared
site storage requires a new invitation. An unavailable or damaged store
returns `unavailable` and recovery guidance. Enrollment does not overwrite
a damaged record.

Use `logout` to release the current worker's signer and clear the page's
private results. The wrapped key stays available for a later `open`.
Use `removeDevice` with the opened identity to remove its wrapped record.
The worker returns the removed identity's public fingerprint. Revoke its
grant separately with the issuing identity. Removing the local device
cannot revoke a copy of the key or a grant on the server. Use a new
invitation to enroll a new device. If site data was cleared or a profile
was lost, use the original enrollment record to identify its old grant.

Each new signed operation checks that the opened identity is still current
in browser storage. A worker with an obsolete identity must open again
before it can sign. Removal checks the identity in the write transaction
so an old worker cannot delete a replacement. Requests already sent can
finish. Stop using the worker and clear the current page on logout or
device removal. Requests from other profiles have separate signing state.

Private browsing can discard the wrapped record when its session ends.
Test for the current identity on every launch. Avoid approving a
short-lived profile for access that you need after restart.

The loopback fixture runs nine visits per browser. It covers signed reads
after restart, different origins and profiles, server revocation, concurrent
enrollment from two tabs, logout, device removal, stale tab refusal, cleared
or denied storage, and a private session followed by a private restart. It
checks the stored record shape and the wrapping key's nonexportable flag.
The macOS qualification passed in desktop Chrome and Firefox. Auth startup
measured 6,540 bytes of JavaScript and 44,848 bytes of Wasm with Brotli.
Same-origin signed reads in the final runs took 24 ms in Chrome and 32 ms
in Firefox. These are single synthetic samples.

## Graph navigation

The CLI dashboard and deferred graph Wasm module use the task node and
dependency readers in `tixology-ontology`. The `navigation` build feature
does not include the RDF export renderer. The worker imports the graph module
when the caller requests graph navigation. The initial read does not load it.
Browser JavaScript contains no graph traversal or signing implementation.

The graph module takes an already authorized JSON-LD page and the pinned
root ID and task path. It rejects a missing root and duplicate visible
identities. It emits bounded, ordered nodes and dependencies between visible
nodes. It accepts at most 64 KiB of JSON, 100 visible nodes and 200 visible
edges. The client does not fetch a complete project export. The service must
give the client an authorized, bounded graph page and its continuation.
The local graph fixture supplies such a page directly. It does not qualify
the future server pagination or product graph view.

## Reproduce the checks

Use the pinned Rust crate locks and matching wasm-bindgen CLI 0.2.130. Install
`wasm32-unknown-unknown`, `wasm-opt`, and `brotli`. The optional synthetic
vector module contains only public test data. Do not publish it.

```sh
cargo test --locked --manifest-path crates/identity/Cargo.toml --test browser_client
cargo test --locked --manifest-path crates/ontology/Cargo.toml --features navigation
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology dashboard::projection
cargo build --locked --manifest-path crates/native/Cargo.toml --bin tixology-native
cargo build --locked --release --manifest-path crates/identity/Cargo.toml --bin tixology-sign
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
TIX_DASHBOARD_SYNTHETIC_VECTOR=1 bash qa/dashboard-web/build.sh "$work"
node qa/dashboard-web/vectors.mjs "$work"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=qa:crates/native/scripts \
  python3 qa/dashboard-web/qualify.py --engine chrome --engine firefox --assets "$work" \
  --native crates/native/target/debug/tixology-native \
  --signer crates/identity/target/release/tixology-sign
```

The Rust and Wasm-vector tests compare the exact pairing request bytes and
complete Nostr header. The Rust verifier rejects modified body bytes. The
graph vector matches native output and rejects a page over 64 KiB. The browser
fixture checks signed task and list reads, branch denial, restart and port
relocation, revocation, and on-demand graph loading. The browser fixture uses
only synthetic data on loopback.

## Size and startup observations

The production bindings were built in Rust release mode, processed by
wasm-bindgen 0.2.130 and Binaryen `wasm-opt -Oz`, and compressed with Brotli
quality 11. The synthetic vector binding is excluded from these results.

| Resource | Brotli bytes | Loading |
| --- | ---: | --- |
| Dedicated worker JavaScript | 910 | Browser authorization |
| Authorization glue | 5,243 | Browser authorization |
| Authorization Wasm | 43,083 | Browser authorization |
| Graph glue | 2,018 | Graph request only |
| Graph Wasm | 21,888 | Graph request only |

The authorization startup uses 6,153 bytes of JavaScript and 43,083 bytes of
Wasm. These are below the 75 KiB JavaScript and 50 KiB Wasm allowances for
authorized startup. The graph module adds 23,906 bytes when requested.
The asset build enforces the two startup budgets. It reports the deferred
graph size separately. There is no hard limit on deferred code size. The
64 KiB graph response limit applies to data. The public shell has a separate 25 KiB gate. See the
[browser access deployment](browser-dashboard-design.md#serve-the-browser-viewer)
for the shell, scoped read contract, and signed browser fixture.

On Apple M5 Max with macOS 26.6, Chrome 159.0.8154.59 opened the stored key
and finished its first signed task read in 41 and 43 ms in two runs.
Firefox 151.0 took 52 and 48 ms. The signed read took 23 and 24 ms in Chrome
and 25 and 23 ms in Firefox. These are fixture observations after navigation. It includes
worker creation, local Wasm load, IndexedDB, signing and the local server
read. It does not include the full dashboard page, browser launch or network
conditioning. The full-view latency and loaded graph response gates from the
[dashboard design](browser-dashboard-design.md) still apply to the product.

## Explore project ontologies

Search by label or IRI, then open an entity to follow incoming or outgoing
links. Select **Evidence** for statement provenance. Select depth one or two
and **Explore this relation** to request a neighborhood along that predicate.
Each search, follow or explanation requests up to eight rows. Neighborhoods
request four entities per page. **Next page** follows the server cursor.
**Back** repeats the previous authorized request, keeping at most 24 queries
in memory. Tab and Enter operate the controls. Focus moves to the result
heading after a request.

**Related entities** follows incoming links for a displayed ticket.
**Back to ticket** returns focus only to a matching ticket in the visible
page of the same project. The browser identity needs separate read access to
ontology sources. Pairing for a ticket branch alone does not grant it.
The server filters sources, including specification, history and vocabulary,
by current access. Partial coverage, truncation and empty readable results
are reported without estimating hidden counts. The client rechecks dashboard
access before and after each request and clears the view on denial.

Run the asset build and the access_hosts.py Chrome fixture on both hosts.
The explorer run used 300 searchable items, a cross-module cycle, a linked
ticket and a restricted source. Across 16 scenarios per host, the explorer
received 4,764 bytes of RDF response bodies per host, including the final
request discarded after dashboard revocation. From submitting the 300-match
query through the second animation frame after results appeared, one local
run measured 145 ms on SQLite and 88 ms on workerd, including 25 ms polling
granularity. The compressed shell was 7,201 bytes, worker 1,294 bytes,
authorization glue 5,494 bytes and authorization Wasm 46,311 bytes.
The separate qa/rdf_neighborhood.py split and combined fixtures produced the
same four entities and SHA-256 on both hosts.

## Shared platform module (`platform_bg.wasm`)

The deferred `platform_bg.wasm` module compiles three Layer 1 Rust crates for
`wasm32-unknown-unknown`: `tixology-config-core`, `tixology-plugin-sdk`, and
`tixology-turn-policy`. The `crates/dashboard-web` crate enables them behind
the `platform` Cargo feature with `--no-default-features`. The worker imports
`platform.js` and `platform_bg.wasm` only when the user runs a check in the
collapsed **Platform tools** panel.

The module exposes 17 `wasm-bindgen` entry points that exchange canonical
UTF-8 JSON strings capped at 64 KiB:

- Configuration: `validate_central_config`, `resolve_central_config`,
  `project_central_config`, `validate_harness_mapping`,
  `validate_runtime_profiles`, `admit_local_placement`, and
  `central_config_schema`.
- Plugins: `validate_plugin_manifest_toml`, `validate_plugin_manifest_json`,
  `validate_plugin_registry_startup`, `project_plugin_registry`, and
  `plugin_manifest_schema`.
- Policy: `verify_execution_brief`, `evaluate_path_policy`,
  `classify_tool_access`, `project_role_guidance`, and `resolve_hook_event`.

Browser JavaScript contains no configuration, plugin, or policy validation
logic. It forwards raw inputs to the worker and renders the returned status,
digest, diagnostics, and output text with `textContent`.

Release builds at commit `04dbcd50` with `wasm-bindgen 0.2.130`, `wasm-opt -Oz`, and Brotli quality
11 measured these sizes and Chrome 159 load times across 20 cold profiles (see
[dashboard-web-wasm.md](../benchmarks/dashboard-web-wasm.md)):

| Gate | Measured | Budget |
| --- | ---: | ---: |
| Public shell (Brotli) | 9,583 bytes | 25,600 bytes |
| Authorized startup JS (Brotli) | 16,805 bytes | 76,800 bytes |
| Authorized startup WASM (`auth_bg.wasm`, Brotli) | 46,350 bytes | 51,200 bytes |
| Deferred `platform.js` (Brotli) | 2,277 bytes | 10,240 bytes |
| Deferred `platform_bg.wasm` (Brotli) | 230,401 bytes | 266,240 bytes |
| Cold deferred `platform_bg.wasm` load + first check | 8.00 ms p50, 8.60 ms p95 | 250.00 ms p95 |
| Warm operation latency (7 ops, 30 calls each) | <= 0.90 ms p95 | 25.00 ms p95 |

Reproduce the parity checks and benchmark with:

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
TIX_DASHBOARD_SYNTHETIC_VECTOR=1 bash qa/dashboard-web/build.sh "$work"
node --test qa/dashboard-web/*.test.mjs
node qa/dashboard-web/vectors.mjs "$work"
node qa/dashboard-web/platform_cli_parity.mjs --assets "$work" --tix crates/cli/target/debug/tix
python3 -B qa/dashboard-web/benchmark_platform_wasm.py --update-published
```

## Cloudflare onboarding

The deployment script builds the browser assets with the tools listed above
and runs `deploy/cloudflare/bundle_dashboard.py` with Python 3. The generated
`onboarding.js` entry point serves the public landing page at `/` and the
dashboard at `/dashboard/`. Only the listed files ship. In particular,
synthetic test vectors stay local. All other requests go to the existing
Worker, including the cold-root access page at `/v1/deployment/request`
and the signed APIs. Deploying an updated version to one site leaves
other sites unchanged until their next deployment.

To test a disposable bundle from the repository root with Chrome installed,
run the following in a subshell. The browser test creates an isolated local
issuer and checks the approved scope against a second, unreadable ticket.

```sh
(
set -eu
mkdir -p crates/worker/build
bundle=$(mktemp -d crates/worker/build/check.XXXXXXXX)
trap 'rm -r "$bundle"' EXIT
(cd crates/worker && worker-build --release --locked --out-dir "${bundle#crates/worker/}")
mkdir "$bundle/web"
bash qa/dashboard-web/build.sh "$bundle/web"
python3 deploy/cloudflare/bundle_dashboard.py "$bundle/web" "$bundle/onboarding.js"
sed -e '/^\[build\]/,+1d' -e 's#build/worker/shim.mjs#onboarding.js#' \
  crates/worker/wrangler.toml > "$bundle/test.toml"
node --test deploy/cloudflare/tests/onboarding.test.mjs
export PYTHONPATH=qa:crates/native/scripts
uv run --no-project --with playwright==1.66.1 python -B qa/dashboard-web/onboarding.py "$bundle/test.toml"
uv run --no-project --with playwright==1.66.1 python -B qa/iam_browser.py --host workerd --worker-config "$bundle/test.toml"
)
```

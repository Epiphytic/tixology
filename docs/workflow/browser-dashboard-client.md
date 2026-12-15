# Portable browser dashboard client

The native CLI and browser share canonical request construction and Nostr
signing in `tixology-identity`. The browser calls the same BIP-340 code as the
CLI. It signs the HTTP method, canonical URL, fresh nonce, and exact body
digest. The browser obtains its origin from the same-origin dedicated worker.
The browser appends the validated operation path to the browser-provided
origin. The native CLI normalizes its configured public origin before
appending the same path. The parity fixtures compare the signed bytes.

The worker implements four named operations. It cannot sign an arbitrary
request or disclose an authorization header to its caller.

| Operation | Method and route under `/projects/{project}` |
| --- | --- |
| Read a task | `GET /nodes/{id}` |
| List readable tasks under a branch | `POST /tasks/list` |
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
The record is bound to the current origin. The public interface gives the
caller only the public key and whether an existing key was opened. There is
no raw-key import, key export, or raw signing method in the production
browser interface.

Web Crypto receives a transient buffer through its browser bindings. This
design does not protect a key from compromised code on the trusted origin.
Rust clears its temporary secret buffers and the transient decryption view.
The browser controls the lifetime of copies used internally by Web Crypto.
The module never transfers a key, encrypted storage record, or signature in
a message to the page.

The pairing operations are typed for the proposed server contract. Local
qualification uses the task and list reads on the existing native host.
The invitation server, lifecycle, and deployed HTTPS checks have separate
qualification.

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
64 KiB graph response limit applies to data. The production public shell
and its 25 KiB gate remain separate from this client module.

On Apple M5 Max with macOS 26.6, Chrome 159.0.8154.59 opened the stored key
and finished its first signed task read in 41 and 43 ms in two runs.
Firefox 151.0 took 52 and 48 ms. The signed read took 23 and 24 ms in Chrome
and 25 and 23 ms in Firefox. These are fixture observations after navigation. It includes
worker creation, local Wasm load, IndexedDB, signing and the local server
read. It does not include the full dashboard page, browser launch or network
conditioning. The full-view latency and loaded graph response gates from the
[dashboard design](browser-dashboard-design.md) still apply to the product.

# Browser dashboard access

## Origin and scope

Use one configured HTTPS dashboard origin for each Tix deployment. Keep the
scheme, host and port constant. Allow only reviewed dashboard code and assets
on that origin. Browser storage scope includes all three values. A new
loopback port would make a browser key stored on that loopback origin
unavailable. The CLI can open the HTTPS dashboard in the selected browser
profile at each launch. The web dashboard does not depend on a running
loopback listener.

Present the dashboard and its restricted read routes on the same origin.
Bind Nostr verification to the public absolute request URL. If a gateway
terminates TLS, give the verifier a configured public origin and an exact
route. Do not let a caller select the public origin with forwarding headers.
Do not issue a redirect for a signed API read. Preserve the path, canonical
query, HTTP method and request bytes through the gateway.

The dashboard origin is in the Tix trust boundary. It can serve code that
uses the browser key. Give that origin a separate host if the deployment also
serves user-controlled HTML or JavaScript. Prohibit third-party scripts and
frames. Set a restrictive Content Security Policy with same-origin script
and connection sources, and disallow embedding. Set `Referrer-Policy:
no-referrer`. Do not share the origin with chat, another app, or untrusted
project content. Use immutable reviewed assets and keep credentials away
from telemetry and support exports.

## Current implementation and reuse

| Existing component | Use in the design |
| --- | --- |
| `crates/cli/src/dashboard.rs` and `dashboard/http.rs` | The CLI checks a scoped reader and reads the root before launch. It binds a random IPv4 loopback port, checks the host, and exchanges the single-use launch secret for an HttpOnly cookie scoped to a random path. The CLI keeps the signer. Preserve that viewer for local operation and as a reference for narrow response handling. |
| `crates/cli/src/dashboard/projection.rs` | Reuse the field allowlists, scope checks, bounds and deterministic view structure in a shared server-side core. Phase view reads the authorized root and status. Task views read status, comments, actions and paginated command execution records. The current view limits phase rows to 128, run paths to 24, and command pages to 20. |
| `crates/cli/src/dashboard/dashboard.js`, `dashboard.css`, `index.html` | Reuse task and phase rendering, redacted command display, responsive layouts and paging patterns. Change data fetch, signed authorization, invitation and denial states. Keep private document values in text nodes. |
| `crates/cli/src/auth.rs`, `agent.rs`, `lifecycle.rs`, `session.rs` | Existing viewer supports a dedicated OIDC bearer profile or a separate nondelegable Nostr reader. Keep signing sessions, local credentials and the optional activity reader in the CLI. The authorizing CLI can sign grant creation and revocation. Do not transfer its credentials to the browser. |
| `crates/identity` | Reuse the Rust Nostr verifier in the native and Worker hosts. It checks request method, exact URL, optional payload hash, event signature and the 60-second clock window. The current Rust signing entry point is native only. Evaluate browser signing separately. |
| `crates/domain`, `crates/native`, `crates/worker` | Reuse grant lineage, time bounds, revocation, read classification and task projections. Keep authority enforcement in the Rust domain and use both hosts for conformance. Reuse SQL and storage on the server. |
| `tixology` root crate, `crates/ontology`, `crates/workflow`, `crates/workflow-lean` | Reuse shared IDs, read-route classification, RDF types and redaction where applicable. Keep RDF materialization, rules and workflow evaluation in the server. Compare their isolated Wasm size before considering any client-side extract. |
| Existing RDF reads | Command and history views already consume scoped JSON-LD. Use bounded statement or neighborhood reads only after validating the grant and the requested root. Keep graph import, backfill, admin export and arbitrary general-purpose queries out of the browser read surface. |

## Browser identity

Generate a fresh secp256k1 key for this dashboard application. Use a current,
reviewed BIP-340 implementation. Create a nonexportable AES-GCM wrapping key
with Web Crypto. Store the wrapping key, a fresh IV and the encrypted scalar in
IndexedDB in one transaction. Bind the wrapped record to the application
version and origin with authenticated data. Keep private key use in a
same-origin dedicated worker if the production implementation uses one.

The nonexportable flag protects the wrapping key against direct export through
Web Crypto. Same-origin code with access to the stored key can still decrypt
the scalar. Do not describe this design as hardware-backed or as protection
against compromised dashboard code, profile theft, browser extensions, or a
compromised browser. Keep plaintext key bytes in memory only during signing.
Clear byte buffers where possible. JavaScript memory clearing is best effort.

Sign each HTTP read with a new Nostr event and unpredictable nonce. Use the
canonical absolute URL, method and SHA-256 of the exact body if present.
Serialize the body once. Retry a read with a new signature. A timestamp outside
the Tix verifier's 60-second window triggers a local clock check and a fresh
attempt. Never extend invite or grant expiry with browser time. Avoid falling
back to unsigned or broader access after any signing error.

Browser storage can be cleared or evicted. Offer a supported persistent-storage
request only as a durability aid. Treat a missing key, an unreadable record, or
an ephemeral profile as a new device. Do not upload or back up private scalars,
sync them across profiles, or silently replace a key associated with active
grants. Each authorization must bind the displayed public-key fingerprint.

## Invitation and grant lifecycle

The lifecycle requirements apply to the dashboard and its issuer. The
server API below implements invitation issuance, pairing and approval.

| Situation | Required behavior |
| --- | --- |
| First unauthenticated GET | Return an inert sign-in shell with generic page title and preview metadata. Include no project, ticket, graph, title, browser key, scope, or data-bearing preload. Authenticated and unauthorized lookups must disclose no inaccessible project details. Disable caching of invitation responses and all private data. |
| Invite issue | An authorized principal creates a random, single-use invitation scoped to the deployment, project and exact task branch. Store only a digest of its secret. The server expires it 600 seconds after issue. The invitation permits pairing only. |
| Chat link | Use an opaque route handle and put the pairing secret in the fragment when the client supports it. Treat the fragment as sensitive because chat products can retain full links. Offer a separate code entry if a chat client drops fragments. Strip the secret from the visible URL immediately. Link previews, app prefetch, HEAD, GET, and browser navigation never consume an invite or create a grant. A regular read link contains an opaque target and no credential. It shows a generic shell to anyone else. |
| Pair and approve | On explicit user action, send a same-origin POST with the invitation proof, browser public key and proof of possession bound to the invitation, target and a fresh challenge. Show the same short fingerprint in the dashboard and authorizing CLI. The authorizer checks the browser fingerprint and exact scope before signing the decision. Atomically consume the invite and create the grant. An uncertain result can be reconciled with a short-lived scoped receipt. Repeated and concurrent attempts cannot create another grant. |
| Return | Read the key in the same browser profile at the stable origin. Check a signed read against current server authority. Do not need a fresh invitation while the grant is live. If no matching live grant exists, show the generic pairing state and do not show cached private data. |
| Grant expiration | Default to 24 hours. Allow a shorter explicit duration. Cap at seven days and at the parent grant expiry. Use a task-subtree grant with only `read`, `delegable=false`, no inherited write or claim, and no automatic renewal. Grant time starts at approval. The 600-second invitation limit is independent of the read grant. |
| Denial | An explicit denial or expired invitation cannot activate a grant. Delete the temporary pairing state. Display a generic denial message to the browser, with a scoped reason available to the authorizer. Do not indicate that a hidden project or ticket exists. |
| Revocation | The authorizer revokes a grant by its recorded ID. Recheck authority on every private data request. Stop private reads when the grant is lost, clear rendered and in-memory data, and close live streams or stop polling. Do not cache private responses in a service worker or cross-tab storage. Already displayed or copied content cannot be recalled. |
| Lost device or storage | Revoke affected grants by ID or use the deployment's key-revocation flow when appropriate. Issue a new invitation. Pair a new key in the new profile. Never reuse the old pairing secret or ask for the original private key. |

Before a production API commitment, verify claim races, grants that expire
between approval and first read, clock skew, issuer and parent revocation,
storage eviction, reconnect, restart, and first-use access from ordinary chat
links. Test preview clients with GET and HEAD and ensure those requests never
create a grant. Verify that a browser reader cannot invoke write, claim,
delegation, administration, or cross-branch graph routes.

## Invitation API

Use project-scoped POST requests under
`/projects/PROJECT/dashboard/invitations/`. All responses use `Cache-Control:
no-store` and `Referrer-Policy: no-referrer`. GET, HEAD and requests with
query strings to this API return a generic 404 without consulting project
data. The dashboard serves its public pairing shell separately.

| Route | Signed JSON request | Success |
| --- | --- | --- |
| `issue` | Issuer sends `scope` and optional `grant_seconds`. | 201 with `version`, `invitation_id`, `secret`, `expires_at`, `scope` and `grant_seconds`. |
| `pair` | Browser sends `invitation_id` and `secret` in the body of a Nostr-signed request. | 200 with `version`, `invitation_id`, `browser_key` and invitation `expires_at`. |
| `approve` | Issuer sends `invitation_id` and the exact paired `browser_key` after checking the displayed fingerprint and issued scope. | 200 with `version`, `invitation_id`, `browser_key`, `grant_id` and grant `expires_at`. |
| `cancel` | Issuer sends `invitation_id` before approval and expiry. | 200 with `version`, `invitation_id` and `cancelled: true`. |
| `receipt` | The paired browser sends only `invitation_id` in a fresh Nostr-signed request. | Returns the approval receipt for 600 seconds after approval while the grant is live. |

The response version is `1`. The invitation ID and secret are 32 and 64
lowercase hexadecimal characters respectively. Keep the secret in the
fragment or transfer it separately. The browser signs the exact POST body
and absolute URL with its Nostr key and a fresh nonce. The secret acts as the
invitation challenge. The server binds the pair to the verified public key.
The first valid browser key occupies the pairing slot. Pairing confers no
read rights. If the fingerprint differs from the one displayed by the intended
browser, cancel and issue a new invitation.

The scope is an existing selected task or specification branch, such as
`/task/releases/verify/` or `/spec/formats/csv/`. The issuer needs a live,
delegable read grant covering that branch. The parent is fixed at issue and
its authority is rechecked on pair and approval. Grant duration starts at
approval, defaults to 86,400 seconds and accepts 1 through 604,800 seconds,
capped by the parent’s expiry. The grant carries only read authority and
cannot delegate or renew. Revoke it using its ordinary grant ID.

Both pairing and first approval require server time strictly before the
invitation's issue time plus 600 seconds. Approval commits the grant and
consumes the invitation in one project transaction. For an uncertain result,
the same issuer can retry approval with the same key and a fresh signed
event while the receipt is available. The browser can check its receipt
during that interval. Receipt lookups consume the signed Nostr event so a
retry needs a fresh signature. An exact event replay returns 409. Unknown
invitations, wrong proofs, revoked authority, expired invitations and
unavailable receipts return a generic 403.

Storage keeps a digest of the pairing secret. Approval and cancellation
erase the digest. The project's maintenance timer removes pending and
cancelled invitations at their invitation deadline, and approved receipts
600 seconds after approval, in batches of up to 64. The receipt deadline
does not shorten a live read grant. Once removed, the invitation cannot
be reconstructed or approved again.

The project audit records one entry per successful issue, first pair,
approval and cancellation, regardless of issuer authentication mechanism.
Entries contain the operation, timestamp, authenticated principal,
mechanism, opaque invitation ID and relevant grant ID. Retries do not
create another transition entry. Audit entries survive cleanup of
invitation state. Keep pairing secrets, digests, scope and raw request and
response bodies out of audit and operational diagnostics, including at
reverse proxies and on the client.

Verify with a disposable signed native and workerd origin and the migration
rewind fixture.

```sh
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib dashboard_invitations
cargo test --locked --manifest-path qa/Cargo.toml --test dashboard_invitations
PYTHONPATH=qa:crates/native/scripts python3 -B qa/dashboard_invitation_hosts.py --host native --profile 20
PYTHONPATH=qa:crates/native/scripts python3 -B qa/dashboard_invitation_hosts.py --host workerd --profile 20
python3 -B qa/test_workflow_working_role_schema.py
```

## Startup budgets

Use a cold browser profile and a cached repeat. Start the clock at navigation.
For an authorized browser, stop when it renders the first task list or task
header from private data. For an unauthorized browser, stop when it renders a
usable pairing action or error. Measure requests and encoded body bytes per
resource. Record the browser, host, row count, new profile, latency, and any
permission or parse failure.

| Check | Proposed first release gate |
| --- | --- |
| Public shell | At most 25 KiB total Brotli-compressed HTML, CSS and JavaScript. No graph or Wasm fetch and no private data. |
| Authorized startup code | At most 75 KiB total compressed JavaScript and 50 KiB compressed Wasm if used. Load optional graph visualization or RDF modules after the first useful view. |
| First graph view | Request at most 100 visible nodes and 200 edges. Cap the encoded graph response at 64 KiB and return a bounded continuation. Do not count or reveal hidden nodes, edges or pages. |
| Authorized first useful view | Median at most 1.5 seconds on local SQLite with the 52-ticket reference fixture. At most four fetches before the first useful view. On a repeatable 100 ms RTT, 10 Mbit/s profile, require p95 at most 2.5 seconds across 20 cold navigations. |
| Enforcement | Audit the response sizes and first-use mark in CI. Failed limits or parse failures must produce an explicit bounded result without a full graph fetch. |

## Proof and reproducibility

The measurements and browser results below come from one Mac. The proof
requires macOS with Google Chrome and Firefox installed in `/Applications`.
It uses Chrome’s mock Keychain option and disposable profiles for both browsers.

The proof in `qa/dashboard-web` uses Node 22 to install two pinned, integrity-
checked packages, then runs only disposable synthetic project and browser
fixtures. It uses the actual Rust native verifier and grant checks. The fixture
is a feasibility test of Web Crypto, browser storage and the signing format.
It is not an invitation server. It does not test Safari, mobile browsers,
production HTTPS, or a deployed Worker. Chrome and Firefox desktop are the
initial qualified engines for the proof. Safari and mobile browser support
require separate isolated browser tests before a support commitment.

```sh
cargo build --locked --manifest-path crates/native/Cargo.toml --bin tixology-native
cargo build --locked --manifest-path crates/identity/Cargo.toml --bin tixology-sign
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp qa/dashboard-web/package*.json "$work/"
(cd "$work" && npm ci --ignore-scripts --no-audit --no-fund)
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=qa:crates/native/scripts \
  python3 qa/dashboard-web/qualify.py --engine chrome --engine firefox \
  --dependencies "$work/node_modules" --native crates/native/target/debug/tixology-native \
  --signer crates/identity/target/debug/tixology-sign
```

For the loopback baseline, set `TIXOLOGY_DASHBOARD_FIXTURE_NATIVE` to the
absolute native binary path and run:

```sh
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology \
  dashboard::native_tests::dashboard_browser_fixture -- --ignored --exact --nocapture
```

The Chrome fixture reports encoded bodies and browser transfer sizes at the
first rendered phase list. The time includes navigation, launch redirect,
asset reads, authorized data reads and browser rendering. It excludes browser
process startup and fixture seeding.

Three cold loopback runs on Apple M5 Max (macOS 26.6, Chrome
159.0.8154.59, native debug build) rendered all 52 phase rows in 1,206,
1,456, and 1,339 ms. The median was 1,339 ms. Each run loaded 28,026
encoded body bytes and reported 29,226 transfer bytes across the document,
CSS, script and phase response. The JavaScript body was 14,554 bytes. There
was no Wasm request. Chrome's resource timing excludes redirect overhead
from these byte totals.

The browser proof passed all five visits on Chrome 159.0.8154.59 and
Firefox 151.0. Browser launches arrived at the same fixture origin from two
different loopback launcher ports. Both profiles reused the same key after
restart. The Rust server accepted the signed read and signed list POST after
grant approval. It denied an unsigned read, a mutated request target, a
mutated request body, a sibling read and a read after revocation. A different
port or fresh profile had no stored key. These are local feasibility
observations. The API and full startup gates still require production
qualification.

References for the browser and request boundaries. [Browser origin
rules](https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Same-origin_policy),
[storage and eviction](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria),
[Web Crypto](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API),
[Nostr HTTP authentication](https://github.com/nostr-protocol/nips/blob/master/98.md).

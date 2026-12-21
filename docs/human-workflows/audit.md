# Audit a HID ticket edit

A HID signs an edit with its own device key. A direct edit uses the human’s
signing key through the human-controlled signer. Review starts with an
independently established origin, project, task-root grant and its principal, branch, actions, expiry and delegation flag,
represented human public key, and the ticket’s canonical path and ID.
The human’s private key stays in the signing environment. The audit verifier
takes no private keys and does not sign or send requests.

## Verify and correlate the request

The Rust API `tixology_identity::hid_audit::verify_ticket_title_edit` accepts
a trusted root and ticket target, original signed grant issuance requests
in parent-to-child order, and the captured signed edit request. Each capture
contains the original Authorization header, exact body bytes as UTF-8, and
a server-side receive time recorded through a trusted capture path. Never use
a timestamp provided by the requesting device. Supply the
authoritative ticket path from the project. A path entered by the requesting
agent provides no trustworthy scope evidence.

The verifier checks exact NIP-98 signatures against their method, URL,
payload and recorded observation time. Each grant must follow the prior
signer and grant ID, stay within its scope and permissions, and respect the
effective deadline and delegation flag. When the pinned human holds the root, that
root anchors the human’s authority. Otherwise the first grant must name
the pinned human. The final signer must
hold the presented grant with `write` access to the ticket. A human name or
an `on_behalf_of` field supplies no authority.

A verified record includes the signing actor public key, the represented
human public key, ordered grant IDs, issuance signature event IDs, the
edit signature event ID, and an operation ID. A fresh signature over the same
exact edit bytes and pinned target, actor, human and grant IDs yields a
new signature event ID and the same operation ID. An operation ID is for
correlation. The server still enforces the edit’s expected version.

The verifier currently accepts title-only, version-checked
`PATCH /projects/{project}/nodes/{ticket}` requests. Payment, message sending,
booking, and Git commit or push need independent authorization and receipts
from the service that owns the effect. The ticket edit verifier rejects
such requests and supplies no dispatch capability.

## Confirm outcomes and handle revocation

Keep the verified intent separate from the observed HTTP outcome. On a
successful edit, retain the HTTP response and an authorized node readback,
including the ticket ID and accepted version. Ordinary node responses
lack a server-signed audit receipt that binds the actor, event ID, outcome,
and server-selected grant. The verified intent proves request signatures
and the presented chain. The authenticated HTTP exchange and readback support
the observed outcome. An independent offline reviewer cannot infer acceptance
or current grant validity from the signed requests alone. The verifier cannot
check server-side grant or signing-key revocations offline.

Preserve failed-authentication and permission-denied outcomes separately
from successful edits. After a connection loss or conflict, check the ticket
through a currently authorized principal before deciding whether the original
edit landed. A matching title and version can assist reconciliation. They do
not identify the actor on their own. Do not blindly retry or re-sign old
queued requests. If authority was revoked while the device was offline,
leave the queued work unsubmitted and have an authorized human review it.
The server rejects fresh requests using the revoked authority.

Treat the raw audit bundle as sensitive. It can carry private ticket data
and authorization headers that remain replayable within the signature window.
Keep the bundle in a restricted evidence store with bounded retention.
Share the verified summary only with audiences allowed to see the ticket
and identity metadata.

## Local verification

Run the HTTP fixture against a disposable native SQLite or local workerd
origin. It uses separate synthetic keys for the root, human, and HID.

```sh
TIXOLOGY_TEST_URL="$origin" cargo test --locked --manifest-path qa/Cargo.toml \
  --test human_audit
```

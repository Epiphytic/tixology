# Delegate a human’s Tix access to a device

Use a distinct Nostr signing key for each Human Interaction Daemon (HID).
Keep the human’s signing credentials in the human-controlled signing environment.
The daemon presents its own public key for enrollment and uses its own private key
for every request. The human authorizes that public key on each Tix origin and
project where the daemon needs access.

## Issue and verify a grant

A human needs an active parent grant whose recipient is the human signer and
whose `delegable` flag is true. Use a parent restricted to the contributor’s
canonical subtree, for example `/task/contributor/`.

Send a signed `POST /projects/{project}/grants` to the selected origin using
the human signer. For a read-only HID, send a body like this:

```json
{
  "id": "contributor-desktop",
  "parent_id": "contributor-human",
  "recipient": "<desktop Nostr public key>",
  "branch": "/task/contributor/",
  "actions": ["read"],
  "delegable": false,
  "expires_at": 1893456000
}
```

Set `expires_at` to the enrollment deadline in Unix seconds. The server requires
a future deadline no later than the parent’s deadline, and inherits the parent’s
deadline when this field is omitted. With no deadline in the lineage, access
lasts until revoked. Confirm the returned grant ID, origin and project used for
the request, recipient, parent ID, branch, actions, delegation flag, and
effective expiry before using the daemon under that grant.

Authenticated reads by the HID are restricted to its available grants. An HID
with only the example grant can read tasks in the subtree and receives a 404
for tasks outside that scope. For a daemon approved to carry all the human's
delegable access on a subtree, use the parent’s action set and set
`delegable: true`. This authorizes the daemon to issue descendant grants within
the parent’s tree, scope, action set and deadline. Grant only the actions the
device needs in routine deployments. A grant also remains subject to any
separate workflow role requirements on a specific operation.

## Revoke or rotate a device

From the human signing environment, send signed
`POST /projects/{project}/grants/{id}/revoke` to the origin where that grant
was issued. Check the returned grant ID and `revoked_at`. Descendant grants
issued through the revoked grant cease to authorize requests. Other HID grants,
including siblings issued under the same human grant, remain valid. A device
with multiple independent grants can retain access through another grant.
Record every grant issued for a device and revoke its grants on every origin
where it was enrolled. For rotation, authorize a fresh device public key under
a new grant ID and retire the old grant.

## Contract and open work

The current contract covers signed, origin-bound requests and server-side
grant checks. A grant recipient identifies a signing key. Host identity and
hardware custody require separate enrollment and proof. Device discovery,
verified device enrollment, and an operator-facing inventory that tracks grant
IDs by origin and project still need an HID integration. A coordinated
multi-origin revocation would need to confirm and report each origin’s result.
Revocation cannot recall data already read or cached by a daemon.

The Rust fixture exercises synthetic keys and disposable hosts with the normal
signed endpoints:

```sh
TIXOLOGY_TEST_URL="$origin" cargo test --locked --manifest-path qa/Cargo.toml \
  --test human_delegation
TIXOLOGY_TEST_URL="$origin" cargo test --locked --manifest-path qa/Cargo.toml \
  --test human_delegation live_grant_expiry_revokes_descendant_access -- --exact --ignored
TIXOLOGY_TEST_URL="$first" TIXOLOGY_TEST_SECOND_URL="$second" \
  cargo test --locked --manifest-path qa/Cargo.toml --test human_delegation \
  revocation_is_independent_per_origin -- --exact --ignored
```

The live expiry check requires a loopback host and waits up to 17 seconds.
For the paired case, supply distinct loopback origins. The test uses the same
project ID and device public keys on both, checks that each signed request
is bound to its origin, and revokes each grant independently.

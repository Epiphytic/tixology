# Open a private home project

A live deployment enrollment and verified human ownership are required. Register
a passkey for the same Nostr account on the deployment, or have the deployment
cold authority record the account after verifying the human owner.

```sh
tix --origin "$TIX_DEPLOYMENT" --profile operator home enroll "$OWNER_PUBLIC_KEY"
tix --origin "$TIX_DEPLOYMENT" --profile human home
```

The public key in the enrollment command is the 64-digit hexadecimal form of the
owner's npub. On the deployment's project access page at
`/v1/deployment/request`, select **Open private home** and authorize the two
requests with the account's Nostr signer. Passkey registration verifies the
account for eligibility. The Nostr signer authorizes project operations.

The deployment serializes the first open and allocates an opaque project ID.
Later opens use the same ID even after restarting the deployment or moving to a
different device. A new device using the original account key can open the home
directly. For a different key already enrolled through the deployment device
proof flow, use the owner profile to permit it.

```sh
tix --origin "$TIX_DEPLOYMENT" --profile human home allow-device "$DEVICE_PUBLIC_KEY"
tix --origin "$TIX_DEPLOYMENT" --profile device home
```

The approved device must still have the original live enrollment grant. Its home
permission expires with that grant's chain or the owner's deployment enrollment.
An independent grant to the device leaves its home permission revoked. A
deployment administrator outside the household receives the same response for an
inaccessible home and an unknown home project ID.

## Initial context for a human-facing agent

Run `tix --origin "$TIX_DEPLOYMENT" --profile human home` using the active human
signer. The JSON object includes `origin`, `project`, `owner`, `public_key`,
`scope` and `mounts`. Use the returned origin, project and scope as the initial
context. `owner` is the account key and `public_key` is the actual signing key,
which can be an approved device. Keep this result private and discard it when
the active signer changes. Resolve it again after login or restart.

Clients integrating at the HTTP layer can sign an empty
`POST /v1/deployment/home`, validate the returned `owner` and `project`, and
sign an empty `POST /projects/{project}/bootstrap` using the same signer.
Bootstrap is repeatable and initializes the regular project forest. Each
operation in that forest still uses current authority.

## Workspace mounts

The CLI can read or update the existing private workspace manifest on Unix. Use
an existing mode-700 directory owned by the active OS user.

```sh
tix --origin "$TIX_DEPLOYMENT" --profile human home --mount-directory "$MOUNTS" \
    attach professional work "$REMOTE_ORIGIN" "$REMOTE_PROJECT" /task/work/ "$REMOTE_GRANT"
tix --origin "$TIX_DEPLOYMENT" --profile human home --mount-directory "$MOUNTS"
tix --origin "$TIX_DEPLOYMENT" --profile human home --mount-directory "$MOUNTS" \
    detach professional work
```

Each attachment names an origin, project, subtree and exact grant. Mount a tree
root for a project view or a narrower subtree for individual ticket or ontology
views and agent references recorded there. The CLI asks that origin to verify
the exact live read grant for the active signing key before saving a mount and
again before returning it. The origin continues to enforce authorization on
every read and write. Mounts are references and store no copied project
content. Inaccessible or revoked mounts are absent from returned context.

Aliases are unique per branch and signer. The same alias can be used on another
branch, and the same project name can exist at different origins. References
remain flat, including when a mount points back to the home. Remote manifests
are never loaded. A device may store up to 128 local references. The private home
project is durable on the deployment. These optional mount manifests are local
to a device and do not synchronize through the deployment.

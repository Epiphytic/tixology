# Project authority

Each project has its own grant tree in its SQLite database. A Nostr key identifies an agent. The operator sets the trusted public key with `TIXOLOGY_OPERATOR`. Configure the endpoint's external origin with `TIXOLOGY_ORIGIN` when serving requests under a public URL. The client signs the exact absolute URL, method, and request body.

## Bootstrap and handoff

Build the signer with `cargo build --manifest-path crates/identity/Cargo.toml`. The following shell example uses a local server on port 8787. Supply your operator secret via `TIXOLOGY_SECRET_KEY` and export the child agent's **public** key as `CHILD_PUBKEY`.

```sh
signer=./crates/identity/target/debug/tixology-sign
project=http://127.0.0.1:8787/projects/demo
post() {
    url="$project/$1"
    body="$2"
    auth=$(printf '%s' "$body" | "$signer" sign POST "$url") || return
    curl --fail-with-body -H "Authorization: $auth" -H 'Content-Type: application/json' \
        --data-binary "$body" "$url"
}

operator_pub=$("$signer" pubkey)
post bootstrap "{\"recipient\":\"$operator_pub\"}"
post grants "{\"id\":\"parser-agent\",\"parent_id\":\"root-task\",\"recipient\":\"$CHILD_PUBKEY\",\"branch\":\"/task/parser/\",\"actions\":[\"read\",\"write\",\"claim\"]}"
```

The child signs with its own key and can delegate all or part of its grant using `parent_id=parser-agent`. The child's parent grant must be live, delegable, and cover the requested branch, actions and deadline. Task, spec, and history are separate trees. A link between nodes gives its reader no additional access. A grant can set `delegable` to false.

Revoking a grant with `POST /grants/{id}/revoke` invalidates access through it for descendants. An independently granted path can still authorize the same key. The operator can revoke a compromised principal with `POST /keys/{pubkey}/revoke`. An agent retries a mutation with a freshly signed event. The server retains accepted event IDs through the end of their validity window.

If the root recipient is compromised, revoke its key and sign `POST /roots/recover` as the configured operator with a replacement `recipient`. This operation retires the previous root grants and returns three new grant IDs. Use those IDs for future delegations. Existing descendants keep their original lineage and cannot gain access through the replacement roots.

Content updates use an `expected_version`. A writer without read access receives the node ID and new version. To add a typed edge, the caller must be able to modify the source and read the target. Task dependencies connect distinct tasks and must be acyclic. A task with a current lease or a completed task can gain a dependency only if that dependency is already completed. A historical record originates in the history tree.

Each signed HTTP body is limited to 64 KiB. Nostr requests with nonempty bodies include a `payload` tag containing the lowercase hexadecimal SHA-256 digest of the exact request bytes. Sign the public scheme, authority, path, and query as sent. Keep duplicate tags out of the event. The accepted timestamp window is 60 seconds in either direction.

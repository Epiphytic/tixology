# Deployment and project authority

## Cold root and working epochs

Each deployment has one configured Nostr public key, `TIXOLOGY_COLD_ROOT`. The cold root signs the initial working epoch, subsequent epochs, and revocations of epoch keys or of the cold root itself. Use a different key pair for each role. Keep the cold key in the OS keystore and use the epoch key for day-to-day work. Each site has its own deployment authority and project data.

A deployment grant can cover all projects, one project, or a branch within one project. Omit `project` and `branch` for deployment-wide access. To grant a scoped read, sign a `POST /v1/deployment/grants` with a live, delegable parent grant. For example:

```json
{"id":"docs-reader","parent_id":"working","recipient":"<agent public key in lowercase hex>","project":"docs","branch":"/spec/","actions":["read"]}
```

The returned `roots` map identifies the corresponding project grants by tree. Use the returned ID as `parent_id` in a project-local delegation. Multiple independent grants can authorize the same agent.

The deployment supports 2,048 live deployment grants, counting epochs. Expiring a grant or revoking its key frees capacity. Project-local grants use the project's own store. The cold root or a live working epoch can revoke ordinary agent keys across the deployment. Other delegates can issue grants within their scope. Only the cold root can revoke an epoch key or itself.

A deployment-wide key revocation removes the key's effective access in every project. It also invalidates every grant that relies on the revoked key anywhere in its ancestry. A descendant retains access where a separate, live chain authorizes it. Open watches recheck authority before sending matching events.

An idle or newly created project may need to catch up with deployment revocations. Each signed project request can apply up to 512 outstanding revocations. If more remain, the server saves its progress and returns HTTP 503 with `deployment authority synchronization pending`. Retry with a freshly signed request. If the ledger stays unchanged, catching up with 100,000 outstanding revocations takes 195 retries after the first request. Project operations, including bootstrap, wait until the final page has been verified. Existing watches close if a matching event arrives before synchronization can finish.

To rotate a working key, authorize a new epoch, reissue the grants you want to keep, then revoke the old epoch. To recover after loss of the cold key, configure a **fresh** cold public key in the deployment and authorize a fresh epoch. Projects retain their data. Old grants do not transfer to the new authority, even when grant names are reused. Keep access to the deployment configuration secured independently of the signing keys.

The native authority ledger is `deployment-authority.sqlite3` in the server's database directory. On Cloudflare it lives in the `PROJECTS` SQLite Durable Object named `/v1/deployment`. Back up this ledger alongside the projects. A project remembers the ledger identity and revision it authorized against. If a restored ledger has a conflicting history, the project fails closed. Recover using a compatible ledger backup, then change the configured cold key if needed.

See the [deployment setup](operations.md) and [CLI reference](../crates/cli/README.md) for key creation and signing commands.

## Project-only operator mode

For a deployment configured with `TIXOLOGY_OPERATOR` alone, each project has its own grant tree in its SQLite database. A Nostr key identifies an agent. The operator sets the trusted public key with `TIXOLOGY_OPERATOR`. Configure the endpoint's external origin with `TIXOLOGY_ORIGIN` when serving requests under a public URL. The client signs the exact absolute URL, method, and request body.

### Bootstrap and handoff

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

Signed HTTP bodies are limited to 64 KiB by default. A project Turtle import or an `ontology_edit` proposal can use up to 528 KiB for its complete signed JSON body, including escaping. Each graph retains its own RDF processing limits, and all edits in a proposal share the one request budget. Nostr requests with nonempty bodies include a `payload` tag containing the lowercase hexadecimal SHA-256 digest of the exact request bytes. Sign the public scheme, authority, path, and query as sent. Keep duplicate tags out of the event. The accepted timestamp window is 60 seconds in either direction.

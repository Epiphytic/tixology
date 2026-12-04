# Scoped secret delivery

A manager uses its own Nostr identity to serve named credentials from a private recipe graph. Tixology verifies the worker's live ticket claim, manager checkout, expiry and recipient policy. The worker sees a catalog with purposes and availability. A relay carries signed, recipient-encrypted bundles between authenticated clients.

## Designate a provider

Grant the designator delegable `secrets-manage` authority over the task branch. Use the lowercase hex public keys returned by `tix pubkey` for the API policy. Save this JSON in `designation.json`, substituting the actual manager and worker keys.

```json
{
  "scope_kind": "project",
  "scope_path": "",
  "reference": "registry-read",
  "manager": "MANAGER_PUBLIC_KEY",
  "recipients": ["WORKER_PUBLIC_KEY"],
  "purpose": "Pull the project's build image",
  "max_ttl": 300
}
```

```sh
tix --profile lead secrets designate designation.json
printf '%s\n' '{"scope_kind":"project","scope_path":"","reference":"registry-read","ttl":300}' |
  tix --profile registry-manager secrets checkout -
```

Retain the returned `checkout_generation` for `renew` and `release`. A second manager can take over after release or expiry. For a task subtree use `scope_kind: "task"` and its root ticket ID as `scope_path`. For deployment-wide references use `tix authority secrets designate` and `tix authority secrets checkout` with `scope_kind: "root"` and an empty path. Each project relay serves its own connected workers. In standalone operator mode a root designation is local to that project.

The closest designated scope wins separately for each reference. If no authorized manager at that scope is checked out, the entry is unavailable. Use `block` or `unblock` to control inheritance and `withdraw` to remove a designation. Keep the checkout live while serving requests.

## Supply credentials

Store a Turtle file readable only by the manager account (mode 0600). For example, a fixed provider command can call a vault or STS with the manager's configured identity.

```turtle
@prefix r: <urn:tixology:secret-recipe:> .
<urn:example:registry> r:reference "registry-read" ;
    r:version "v1" ;
    r:recipient "WORKER_PUBLIC_KEY" ;
    r:command '["/usr/local/libexec/issue-registry-token"]' .
```

Use exactly one of `r:command`, `r:file` (an absolute path to provider JSON) or `r:encryptedLiteral`. A command runs with a fixed argument list. Its `TIX_SECRET_OPERATION_ID` identifies retries. Declare `r:idempotent true` only if the provider guarantees the same issuance for that operation ID. A provider returns a single JSON object such as `{"bundle":{"value":"example"},"expires_at":1900000000}`. A bundle can instead contain an `env` map. An optional provider revoke handle and fixed `r:revoke` command allow provider-side retirement.

```sh
tix --profile registry-manager secrets serve --recipes /private/registry.ttl
```

Ticket edits, comments and ontology imports have no ability to install executable recipes. Select the trusted recipe graph on the manager host.

## Use a credential

```sh
tix --profile worker claim-next --lease-seconds 300
tix --profile worker secrets catalog TICKET --generation LEASE_GENERATION
tix --profile worker secrets session TICKET LEASE_GENERATION -- /absolute/path/to/worker
```

Inside that worker process:

```sh
tix secrets fetch registry-read
tix secrets exec registry-read -- /absolute/path/to/consumer
tix secrets evict
```

The consumer receives a scalar on standard input or a bundle through its environment. For environment bundles, explicitly allow each name, for example `tix secrets exec registry-read --env REGISTRY_TOKEN -- /absolute/path/to/consumer`. A worker may pass `--prefetch registry-read` to `secrets session` when the private recipe allows it with `r:preemptive true`. The worker session holds ciphertext in memory. Before releasing plaintext, the CLI rechecks both generations and their current authority with the server. An unreachable server prevents local release. Force takeover makes old deliveries unusable, including a late delivery with a longer expiry. Within one valid generation, the later expiry wins and an equal expiry leaves the cached bundle intact. Credentials already passed to a running consumer remain subject to provider revocation and expiry.

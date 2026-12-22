# Scoped secret delivery

A manager uses its own Nostr identity to serve named credentials from a private recipe graph. Tixology verifies the worker's live tix claim, manager checkout, expiry and recipient policy. The worker sees a catalog with purposes and availability. A relay carries signed, recipient-encrypted bundles between authenticated clients.

Start with [the supervisor walkthrough](supervisor-setup.md) to configure
task defaults and select a worker. Provider readiness checks delivery
requirements. Use `tix why` separately to check selection and eligibility.

## Designate a provider

Grant the designator delegable `secrets-manage` authority over the tix branch. Use the lowercase hex public keys returned by `tix pubkey` for the API policy. Save this JSON in `designation.json`, substituting the actual manager and worker keys.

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

Retain the returned `checkout_generation` for `renew` and `release`. A second manager can take over after release or expiry. For a tix subtree use `scope_kind: "task"` and its root tix ID as `scope_path`. For deployment-wide references use `tix authority secrets designate` and `tix authority secrets checkout` with `scope_kind: "root"` and an empty path. Each project relay serves its own connected workers. In standalone operator mode a root designation is local to that project.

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

Tix edits, comments and ontology imports have no ability to install executable recipes. Select the trusted recipe graph on the manager host.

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

The consumer receives a scalar on standard input or a bundle through its environment. For environment bundles, explicitly allow each name, for example `tix secrets exec registry-read --env REGISTRY_TOKEN -- /absolute/path/to/consumer`. A worker may pass `--prefetch registry-read` to `secrets session` when the private recipe allows it with `r:preemptive true`. The worker session holds ciphertext in memory. Before releasing plaintext, the CLI rechecks both generations and their current authority with the server. An unreachable server prevents local release. Force takeover makes old deliveries unusable, including a late delivery with a longer expiry. Within one valid generation, the later expiry wins and an equal expiry leaves the cached bundle intact.

A worker can check provider readiness for the task’s current effective work
revision under its live claim without manager authority:

```sh
tix secrets claim-readiness ticket --generation "$LEASE_GENERATION" --revision "$WORK_REVISION"
```

The check reports `ready`, `not_required`, or `unavailable`. It exits unsuccessfully
for an unavailable provider, a stale or foreign claim, a revision mismatch, or
an unverifiable response. A positive result requires a matching receipt from the
local supervised provider and more than two seconds before claim expiry. The check does not fetch credentials.

## Managed Codex consumers

Agent-turn 0.33.0 can start a private recipient for each required reference
on macOS. The worker broker signs only. An independent manager authorizes
a short-lived decryption key for the exact claim, revision and reference.
Use a supervised manager under separate custody. Keep its provider state,
recipes and credentials out of the worker account. A fresh claim or resume
must pass authorization again. Tasks without references need no controller.

1. Add `r:scopedRecipient "true"` to the private recipe and keep the
   authorized worker in its recipient list. Run `tix secrets supervise`
   with the manager's checkouts and recipes. Use a scalar bundle.
2. Put a version 1 policy in a dedicated private directory outside the
   workspace (directory mode 0700, policy mode 0600). Pin a root-owned native
   executable at a canonical absolute path outside worker control. Replace
   the placeholder with the SHA-256 of its bytes. Use fixed arguments and
   a timeout of 1 to 30 seconds. Enable prefetch only when the provider
   recipe also permits it.

   ```json
   {
     "version": 1,
     "consumers": {
       "registry-read": {
         "argv": ["/opt/registry/bin/pull-approved-image"],
         "sha256": "EXECUTABLE_SHA256",
         "timeout_seconds": 15,
         "prefetch": false
       }
     }
   }
   ```

3. Start the worker signing session first. Run the trusted supervisor
   inside `tix --profile worker session run -- /absolute/path/to/supervisor`.
   Automatic session creation refuses an inherited controller descriptor.
   The supervisor creates a private Unix socket pair. Pass one end
   to the independent manager outside the worker signing session. The
   manager runs `tix secrets recipient-controller --fd FD --recipes FILE
   --policy-sha256 DIGEST`. Pin the SHA-256 of the exact policy file bytes.
   Pass the peer to `agent-launch.py` with `--secret-controller-fd FD` and
   `--secret-consumer-policy /absolute/path/to/policy.json` before the host
   separator. Each process inherits only its own endpoint. Close the
   supervisor's extra copies. The worker host must never inherit the FD.
   Use the same CLI build for the manager controller and the worker.
   Drain the assignment and restart the controller when upgrading this
   private protocol.
4. Inside the authorized assignment run `tix secrets consume registry-read`.
   The pinned program receives the value on stdin with an empty environment.
   Its output is discarded. Choose a program that never logs the value or
   leaves it in files. The worker cannot select a different command or read
   the bundle through the managed session.

Every required reference must use a scoped recipe before you enable
managed delivery. A mix of legacy and scoped recipes blocks the launch.
Standalone native sessions remain available for legacy recipes. Other
managed hosts, including Claude and OpenCode, cannot start protected
assignments through this launcher. Use a supported worker for those tasks.

Protected launches require verified socket restrictions and denial of
access to the policy directory. Linux Codex launches with required references
are currently refused. A missing controller, changed policy, expired claim
or lost authorization prevents delivery. Provider cleanup remains necessary
for credentials already used. See `qa/scoped_secret_recipient.py` for the
synthetic socket-pair fixture on SQLite and local workerd.

For tasks with mandatory eligibility, the server also checks the trusted claim session before listing the claim's catalog, authorizing a prefetch or delivery, and releasing a cached bundle. Configure any model or host replacement as a new trusted session and revoke the prior session when it stops meeting the task's requirements. Policy changes can also invalidate existing evidence. The worker may see `WORKER_INELIGIBLE` with a generic message. Claim-selection flags such as `--ignore-worker-requirements` only skip optional preferences. Recovery requires a currently eligible session and a current claim. Credentials already passed to a running consumer remain subject to provider revocation and expiry.

## Delegate a short-lived credential

Use a delegated recipe only when the provider permits delegated credentials.
Keep the retained credential in the operating-system credential store under
the helper's account. Use a separate private recipe outside the workspace.
Set `r:scopedRecipient "true"`. Set `r:command` to the complete helper
argument list. Do not enable prefetch or use a separate revoke command.

Add an `r:delegation` JSON literal with these fields.

| Field | Value |
| --- | --- |
| `consent` | Set to `true` after the operator approves this provider and account. |
| `provider`, `account` | Local identifiers for the provider and account. |
| `allowlist`, `allowlist_sha256` | Canonical path and SHA-256 of the private allowlist. Use `{"version":1,"providers":["example"]}` for the synthetic provider `example`. |
| `state_directory` | Canonical path of an owner-only directory outside the workspace. Use the same directory for all supervisors of this provider and account. |
| `argv_sha256` | SHA-256 of the full argument array as compact UTF-8 JSON. |
| `sha256` | SHA-256 of the root-owned helper executable. |

Use the native supervisor and private recipient protocol. The supervisor
starts the pinned helper with a clean environment. It sets
`TIX_SECRET_ACTION`, `TIX_SECRET_OPERATION_ID`, `TIX_SECRET_PROVIDER` and
`TIX_SECRET_ACCOUNT`. For `issue`, it also sets `TIX_SECRET_EXPIRES_BY` to
a Unix timestamp. The helper uses the operation ID to identify the release
during revocation.

For `issue`, the helper must complete any replacement of the retained
credential in the operating-system credential store before it returns.
Return one JSON object with `value` and `expires_at`. Return only the
short-lived credential. Its expiry must be no later than
`TIX_SECRET_EXPIRES_BY`. The supervisor checks that more than two seconds
remain on the credential. The private recipient releases the value once to
the pinned consumer. For `revoke`, the helper must revoke that operation's
credential before it exits successfully.

The supervisor records operation metadata in the state directory before it
calls the helper for issuance or revocation. It keeps the operation ID in a private `.revoke` record
until the helper confirms revocation or the supervisor verifies that issuance did not start. If a revocation cannot start, the
running supervisor retains it for the next sweep. If the helper starts and
the result is uncertain, the operation stays pending.

On a normal stop, the supervisor attempts to revoke each issued credential.
It retries revocations that could not start for up to 40 seconds during
shutdown. The last helper can run for another 30 seconds. The supervisor
keeps records for unresolved revocations.
An active supervisor holds an owner lock for its records. A stopped
supervisor's unresolved records prevent another supervisor from starting.

Stop the supervisors for the account before reconciliation. Revoke every
operation ID in the account's `.revoke` records. Resolve any pending
operation in the provider and in the credential store. Remove the
`.revoke` records and any pending account record after the custodian
verifies the account state. Keep the account lock file in the state
directory. The first line of each `.revoke` record contains the operation ID.

## Supervise a provider

Use a separate manager identity for the provider. Designate that manager
before you start supervision. Supervision uses existing designations and
never grants authority.

Put the selected checkout scopes in a JSON file. Set the file mode to
0600. Use a TTL from 12 to 3600 seconds. Select up to 64 checkouts.

```json
[
  {"scope_kind":"project","scope_path":"","reference":"registry-read","ttl":120}
]
```

For a task scope, use its root tix ID as `scope_path`. For a deployment
root scope, set `scope_kind` to `root` and `deployment_wide` to `true`.
The manager uses the authority endpoint for that checkout and serves its
project relay. An empty checkout list returns `not_required`.

Start the manager on the supervisor host outside the supervisor signing
session. Use the same state directory for the manager and the readiness
check.

```sh
tix --profile registry-manager secrets supervise \
  --checkouts checkouts.json --recipes /private/registry.ttl
```

Wait for `{"status":"ready"}`. The process renews its checkouts and
checks its relay connection. If the same provider is ready on this host,
a second invocation returns `{"status":"reused"}`. Use one provider
process per manager identity and project. Keep all its recipes in one
graph. The local process lock applies to `secrets serve` and
`secrets supervise`. Do not run the same manager identity for the same
project on another host.

Check the selected task and worker before dispatch. Use a supervisor
identity with read and `secrets-manage` authority for the task branch.
The worker does not need that authority or access to the manager's files.

```sh
tix --profile lead secrets task-readiness TICKET --worker WORKER_PUBLIC_KEY \
  --expected-revision WORK_REVISION
```

Dispatch when the command exits with status 0. The result is `ready`
when each effective reference has a live checkout and a ready local
provider for that worker. A task with no requirements returns
`not_required`. This check does not issue credentials.

If a reference reports `checkout_unavailable`, check its scope,
designation and recipient policy. Check the worker's read and claim
authority on that task. If it reports `provider_not_ready`,
check the manager process, its recipe and its relay connection. Run the
check on the provider host under the same OS account. An unverified
remote provider does not satisfy this check.

Send SIGTERM or press Ctrl+C to stop the supervisor. It clears readiness
and releases the checkout generations it acquired. After an abrupt
stop, restart with the same checkout configuration to renew retained
generations. If authority or the network prevents release, wait for the
checkout to expire. If the manager stops before it records a new checkout
generation, wait for that checkout to expire. A new supervisor does not
take over an unrelated checkout.

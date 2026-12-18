# Select a worker and check its secret provider

Start with a disposable project on a [local server](../crates/cli/README.md#connect-to-a-local-server).
Use a fresh test account and credential store. Keep the project administrator,
manager and worker identities separate. Use the same origin, project and
CLI build in each account. Run `tix --version` and `tix pubkey` in each.
Use only synthetic values for this exercise.

## Compare task templates offline

The first draft accepts any worker with the necessary authority. The second
asks for a particular harness, model, sandbox, network, operating system,
architecture and a project-specific CPU label. The last command constructs
a matching example. In a real deployment supply only verified public labels.

```sh
# Offline examples
labels='{"harness":"codex","llm":"example","sandbox":"workspace-write","network":"restricted","host.os":"macos","host.arch":"aarch64","custom.cpu":"fast"}'
tix template task
tix template task --execution-requirements "$labels"
tix worker-capabilities --capabilities "$labels"
```

Use `tix worker-capabilities` without arguments to see the platform of the
running binary. `--discover-worker-capabilities` sends just those two labels
during selection. Choose either discovery or an explicit map. See
[ticket fields](ticket-fields.md#set-execution-requirements) for alternatives,
matching rules and mandatory session attestations.

## Add a task with a default reference

In the administrator account create a parent and check the initial policy.
Use these examples only on an empty project with policy revision zero.

```sh
printf '%s\n' '{"id":"release","path":"/task/release/","title":"Release fixtures"}' |
  tix request POST /nodes --json -
tix secrets authoring-policy
```

Save this as `authoring.json`. It describes which tasks need a reference.
It contains no provider arguments or credential values.

```json
{
  "expected_revision": 0,
  "enabled": true,
  "references": {"registry-read": "Pull the synthetic build image"},
  "defaults": {"/task/release/": ["registry-read"]}
}
```

Run the offline examples in the same shell to define `labels`. Preview
the signed defaults before creating the child. Confirm that the stored
effective list includes `registry-read` even though the add command never
names it. Stop if the result is a proposal and wait for its approval.

```sh
tix secrets authoring-policy authoring.json
tix template task --path /task/release/build/ --execution-requirements "$labels"
ticket=$(tix add 'Build the synthetic image' --parent release --kind task \
  --execution-requirements "$labels" --ids-only)
tix read "$ticket" | jq '.document | {execution_requirements, secret_references}'
```

A template using `--secret-reference` also needs a signed preview with
`--path`. For an additional reference, register its public purpose first.
See [default and explicit references](ticket-fields.md#set-logical-secret-references).
The server stores the effective list with the revision. Read it again after edits.

## Check selection and delivery separately

Set `worker_public_key` to the output of `tix pubkey` in the worker account.
In the administrator account, grant access to this child only. Keep the
grant ID for retirement and the revision number for the readiness check.

```sh
path=$(tix read "$ticket" | jq -er .path)
tix delegate - <<JSON
{"id":"worker-child","parent_id":"root-task","recipient":"$worker_public_key","branch":"$path","actions":["read","claim"],"delegable":false}
JSON
work_revision=$(tix why "$ticket" --worker-capabilities "$labels" | jq -er .work_revision)
```

Share only the ticket ID
and approved labels with the worker. In its account, compare the default
queue with the matching queue. Inspect the mismatch before any override.

```sh
tix ready --json
tix why "$ticket" --worker-capabilities '{"harness":"codex"}'
tix ready --worker-capabilities "$labels" --json
tix why "$ticket" --worker-capabilities "$labels"
tix ready --ignore-worker-requirements --json
```

Missing labels appear under `worker_requirements`. Use the same selection
arguments for the actual claim. The last command ignores advisory preferences
for one read. It cannot bypass mandatory session eligibility, grant scope,
dependencies or secret recipient checks. A matching worker may still have
no provider. A ready provider cannot attest a worker.

1. Have the administrator [designate the manager](scoped-secrets.md#designate-a-provider)
   for `registry-read` and the worker public key. Use the designation only.
   Let supervision acquire the checkout. Give the manager the required
   secrets-management scope.
2. In the manager account create a private recipe using a synthetic scalar
   bundle. Enable `r:scopedRecipient "true"` for each required reference.
   Follow [provider supervision](scoped-secrets.md#supervise-a-provider)
   to create the checkout file and run the forwarder. Wait for readiness.
   Keep it running so that it renews the checkout.
3. On the provider host use a scoped supervisor profile with read and
   `secrets-manage` in the same local provider state. Use the effective
   work revision, which can differ from the node version.

   ```sh
   tix secrets task-readiness "$ticket" --worker "$worker_public_key" \
     --expected-revision "$work_revision"
   ```

4. Proceed only on a successful `ready` or `not_required` result and an
   eligible worker. For a protected assignment use the [managed launch
   procedure](scoped-secrets.md#managed-codex-consumers). Start the signing
   session before passing the controller descriptor. The trusted supervisor
   installs the pinned consumer, creates the socket pair and passes each
   endpoint privately. Inside the assignment run `tix secrets consume registry-read`.
   Protected launches require supported macOS Codex socket restrictions.

## Recover and stop

For `checkout_unavailable`, verify the closest designation and live checkout.
For `provider_not_ready`, verify the forwarder, relay, recipe and local state.
For a failed consumer check, compare policy bytes, executable digest, the
controller version and sandbox access. Never print credentials to diagnose
a failure. Recheck the signed claim and current revision after a disconnect.

Finish the assignment through its normal signed handoff. Confirm release
before reuse. Stop the controller, send SIGTERM to the supervised provider,
and confirm checkout release. After a crash restart with the same checkout
configuration or wait for expiry. Retire the test grants (including `tix request POST /grants/worker-child/revoke --json - <<< "{}"` in Bash) and dispose of
the test credential store after checking read denial.

The [synthetic recipient test](../qa/scoped_secret_recipient.py) exercises
the manager and worker with distinct test keys on SQLite and local workerd.
It uses a test signing broker under one OS account. It does not qualify
separate host accounts or send a model request.

Run from a clean checkout with the repository's Rust and workerd tools,
Python 3, jq and Codex on PATH. Use Bash and a short temporary path for
Unix sockets. Codex sandbox preflight requires macOS. For direct delivery
on Linux, skip both Codex lines and unset TIX_QA_CODEX.

```bash
set -eo pipefail
export CARGO_TARGET_DIR="$PWD/qa/target"
export PYTHONPATH="$PWD/crates/native/scripts:$PWD/qa"
export TIX_QA_CODEX="$(command -v codex)"
test -x "$TIX_QA_CODEX"
for crate in identity native cli; do
  cargo build --locked --manifest-path "crates/$crate/Cargo.toml"
done
broker=$(cargo test --locked --manifest-path crates/cli/Cargo.toml \
  --bin tix --no-run --message-format=json |
  jq -r 'select(.executable!=null and .target.name=="tix")|.executable' | tail -1)
for host in native workerd; do
  python3 -B qa/scoped_secret_recipient.py --host "$host" \
    --cli "$CARGO_TARGET_DIR/debug/tix" --broker-test "$broker"
done
```

Each host starts with a fresh project. The test times 20 selection scans
over four tasks and reports elapsed time per worker session, including
startup. With Codex enabled, each reference gets a fresh signed claim
and a sandbox preflight. The broker child then runs the pinned consumer
outside Codex. Only synthetic values are used. The test also checks
handoff, provider loss, lease expiry, takeover and session revocation.

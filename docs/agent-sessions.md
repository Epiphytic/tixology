# Bounded worker sessions

Open `/v1/deployment/request`, sign in with a passkey and expand **Delegate an
agent session**. Enter the agent ID and the worker's new Nostr public key. Read-only is the
default. Find accessible projects, choose one or all discovered projects, then
review the exact branch list before opening. Discovery uses the caller's live
project-scoped deployment grants and private home. For a project known only
through an unscoped deployment role or a workspace reference, enter its exact
ID and branches directly. The deployment has no global project roster. Review
validates every selected branch. The same review and
confirmation steps apply to admin and to a replacement session with larger
scope. Later workspace links do not change an open session.

Keep the human account key and passkey on the client. Generate a distinct worker
profile for each session and keep its key on the worker. Copy the reviewed
manifest as exact bytes, with no trailing newline, then sign it from that worker.

```sh
tix --origin "$TIX_DEPLOYMENT" --profile "$WORKER_PROFILE" worker-proof reviewed.json
```

Paste the returned authorization header into **Worker proof** and confirm the
session using the human signer. Sign worker operations with the worker profile.
The same project route is available to an API client that signs NIP-98 requests.
Use **Cancel session**, sign out, or ask the deployment cold root to revoke the
worker key when the session must end early.

The normal session lifetime is at most ten minutes. Each manifest holds up to
sixteen projects and sixteen branches per project. Workers cannot reuse a key
from an existing session. Once opened, the worker key is fenced from ordinary
deployment and project routes. The session API accepts at most 1,024 distinct
operations per session and rechecks current authorization per operation.

## Session API

All control actions below use an authenticated passkey login on the same
deployment and a Nostr-signed POST. Its signer is the account key or a currently
enrolled device whose live authority also covers the requested projects.

- `/v1/passkeys/agent-sessions/projects` accepts an agent ID and mode, and returns the discoverable projects with effective branch scopes.
- `/v1/passkeys/agent-sessions/review` accepts the exact origin, human, device,
  worker and agent identities, the nonce, expiration, mode and a project-to-branch
  map. It returns the normalized manifest and a single-use review reference.
- The worker signs the returned manifest bytes for POST
  `/v1/passkeys/agent-sessions/proof`. That path identifies the proof purpose.
- `/v1/passkeys/agent-sessions/open` accepts `review` and `worker_proof`.
  The human confirmation signs that exact review reference, which is bound to
  the originating login and device.
- `/v1/passkeys/agent-sessions/cancel` accepts `session`.

A worker signs only the following operations under
`/projects/{project}/agent-session/{session}`.

| Mode | Operation | Request |
| --- | --- | --- |
| Any | `GET /nodes/{id}` | Read scoped node metadata |
| Read/write or admin | `POST /nodes` | Create a task or specification with `path` and `title` |
| Read/write or admin | `PATCH /nodes/{id}` | Change `title` using `expected_version` |
| Admin | `PUT /priority/{id}` | Change task `priority` using `expected_version` |
| Live conversation run | `POST /conversations/{thread}/actions/{action}` | Execute a [typed conversation action](agent-conversations.md#typed-project-actions) |

The project assigns node IDs for worker creation. Worker-created tasks require
human acceptance before they can enter the ready queue. If a signed project
policy requires duplicate reconciliation, task creation goes through human
review instead of exposing duplicate candidates to the session. The API excludes ordinary project mutations and keeps the worker outside
uploads, secrets, CI, workflow operations, grants, and lease actions. Out-of-scope
nodes have the same response as missing nodes. Project and role permissions are
checked independently for the human and any enrolled device. An admin-mode
write also needs delegable authority in the current project.

The deployment records the exact reviewed manifest, both opening proofs, and the
signed event for each admitted operation. An admission record captures an
authorized attempt. The project response confirms the operation result.

## Authorization boundary for host integrations

`authorize_agent_session` runs inside the deployment authority transaction. The
host supplies the verified signed request, the cold root, exact origin, project
and session. It returns an authorization bound to the human, device, worker,
agent, generation, session, project, action and signed event. The project host
checks this binding, the remaining deadline, and local project rights in its
transaction. Follow-up admission integrations can reuse the same live authority
information while keeping their own effect-specific allowlists.

The deployment transaction is the authorization point. Revocation, logout,
membership loss and agent grant withdrawal reject later admissions. An
operation admitted before revocation can finish within the five-second
authorization window and its original expiry. A worker request never gains
authority from the deployment projection version alone. Workerd resolves live
authorization after preliminary awaited work. Native holds the deployment
authority transaction during the local operation once the project projection has
been reconciled.

## Verify locally

```sh
export PYTHONPATH="$PWD/crates/native/scripts"
uv run --no-project --with playwright==1.66.1 python -B qa/iam_agent_sessions.py --host sqlite --profile
uv run --no-project --with playwright==1.66.1 python -B qa/iam_agent_sessions.py --host workerd --profile
```

The fixture uses a synthetic Chrome passkey and distinct fixture signing keys.
It covers review, proof, confirmation, scope isolation, pending task creation,
watch delivery, cancellation, replay, downgrade, revocation, and logout.

On the local development host, 30 signed session reads took 1.070 seconds on
debug Native SQLite and 0.479 seconds on release workerd with the final fixture.

## Offline placement simulator

A human listener runs coding turns locally by default. To qualify explicit
placement without calling a cloud provider, initialize an isolated listener
root for one deployment and project.

```sh
tix --origin "$TIX_DEPLOYMENT" human-listener --root "$LISTENER_ROOT" \
  init --engine "$CODING_ADAPTER" --simulator-project "$PROJECT"
```

Prepare and confirm the worker session as usual. Add `--simulated cold` or
`--simulated warm` to the listener's `run` command. A cold turn reserves new
simulated capacity. A warm turn requires a previously enrolled, verified, and
drained simulator instance from a successful turn. Warm mode refuses when
that exact instance cannot be reused. Either mode can run an authorized file
or conversation input. Omit the option to use the local placement.

Paired chat shows cold and warm availability reported by the signed listener.
Cold requires an open provisioning window and capacity. Warm requires the
same verified idle instance the listener advertised. If the report expires,
the selected simulator stops accepting new messages until readiness returns.
If the selected placement stays unavailable, stop and pair again to choose
another placement.

If Stop reports a connection error and sign-out also fails, retry **Stop chat**
while the browser session is still signed in. A failed sign-out clears the chat
view and preserves the pending Stop action. If a new pairing code is rejected
immediately, check that the listener and service clocks agree before opening
a fresh pairing link.

The simulator uses local SQLite provider, budget, and transport state. It
runs the copied adapter through the existing local process sandbox with a fresh
home and workspace for each turn. It makes no remote provisioning calls. The
profile pins the deployment, project, adapter bytes, and simulator image.
The supervisor verifies the copied adapter again before running it. The
controller generates distinct simulator-only operator, provisioner, and host
identities and keeps that material outside the sandbox. The configuration
accepts no cloud credentials. This mode does not enable secrets or connector
access. Real cloud placement is unavailable.

The simulated provider can hold two instances. The listener admits one
simulated turn at a time and can retain one verified idle instance.
Concurrent and daily budgets charge synthetic infrastructure and model units
once per simulated instance. Warm turns reuse that reservation and do not
incur a separate model charge. The reply identifies a simulated placement
with `placement.provider` set to `simulator` and `placement.mode` set to
`cold` or `warm`. Warm reuse is available for up to two minutes after host enrollment. Fresh
provisioning expires one hour after initialization. The same signed worker
run authority guards both placements. Simulator creation and cleanup use
exact instance ownership and durable operation tokens. If a launch or
cleanup response is uncertain, the listener keeps custody until it can
confirm cancellation, absence, or a verified drain. A revoked run still
allows custody cleanup. Local turns continue without the simulator.

The signed browser fixture covers local and simulated conversation turns,
lost create replies, delayed creation, warm isolation, and cleanup after
conversation deletion. Build the CLI, then run the fixture against both hosts.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix
PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 python -B \
  qa/iam_agent_sessions.py --host sqlite --conversation-cli crates/cli/target/debug/tix --profile
PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 python -B \
  qa/iam_agent_sessions.py --host workerd --conversation-cli crates/cli/target/debug/tix --profile
```

A local profile run measured 558 ms for the cold turn, including recovery of
the lost create reply, and 462 ms for the warm turn on SQLite. With local
workerd the same turns took 464 ms and 437 ms. The adapter answered one
fixture prompt per turn. The provider and simulator charged two capacity
slots at most. A separate signed simulator profile exercised 32 lifecycles in
7.91 s.

```sh
cargo test --locked --manifest-path crates/agent-cloud/Cargo.toml --test simulator \
  profile_32_signed_simulator_lifecycles -- --ignored --nocapture
```

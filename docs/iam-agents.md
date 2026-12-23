# Agent directory access

A cold-root deployment hosts one agent directory per active ledger generation. Open `/v1/deployment/agent-access` on the deployment origin and sign requests with a Nostr browser extension, or use `tix access agent` with a local Nostr profile.

The cold root, live deployment epoch holders and named deployment superusers can register agents and manage their grants. The directory records the registering account for the generation. The registrant can enter conversations with its agent while it retains directory administrator authority. Other callers need an explicit conversation grant. Current directory administrators can issue grants, and an explicit agent administrator can inspect and revoke grants on that agent. Every use of an agent grant checks whether its issuer remains a directory administrator. Losing issuer authority suspends its grants, including those issued by a registrant. Restoring authority to that same key restores unrevoked grants whose own expiration still permits access. A replacement administrator can manage an existing agent and issue fresh grants under their own key. Rotation to a new deployment generation establishes a new directory.

| Action | Permission |
| --- | --- |
| `discover` | List and inspect the agent's directory entry |
| `converse` | Pass admission for a conversation targeting the agent |
| `configure` | Update the agent's display name |
| `administer` | Inspect and revoke agent grants |

Direct grants name a Nostr public key. Project grants name a project and a minimum named role. The role order is viewer, contributor, maintainer and project administrator. Each use of a project grant checks the caller's live role in the exact project context. A custom branch grant, a deployment-wide grant without a named project role, and membership in a different project cannot satisfy this check. Revocations and expiration take effect on the next request.

Agent grants concern directory and conversation access. The agent still needs its own independently issued credentials and permissions for project data. Directory grants confer no ticket, filesystem, secret, queue, pool or spending authority.

## CLI

Select the deployment using `--origin` or `--site` and an appropriate local signer.

```sh
tix access agent register assistant "Workspace assistant"
tix access agent grant assistant alice --principal "$USER_PUBLIC_KEY" --action discover
tix access agent grant assistant support --recipient-project support \
  --minimum-role contributor --action discover --action converse
tix access agent list --in-project support
tix access agent inspect assistant --in-project support
tix access agent inspect assistant --grants
tix access agent revoke assistant alice
```

Use `--expires-at` with a Unix timestamp in seconds to expire a grant. Grant IDs remain reserved after revocation. The directory allows 256 registrations per generation and 256 grant records per agent, including revoked and expired records.

## Conversation admission

A host calls `tixology_domain::require_agent_conversation` with its authenticated request, configured cold root, target agent ID, and the project bound to the conversation, if any. Resolve that context from the target resource in the deployment transaction. Continue with admission only on success. Call the guard on each use before revealing details, persisting any work, reserving spend, or allocating a worker. Keep authorization and the persisted admission in the same deployment transaction. Existing worker systems still enforce their independent pool and spending limits.

The signed `GET /v1/deployment/agents/{id}/converse` route, and its `/projects/{project}/converse` variant under the agent, expose a read-only preflight. They return `{"allowed":true}` for an authorized signer. Consumers must recheck permission at admission since a successful preflight can be followed by revocation.

## Local verification

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/iam_agents.py --profile
cargo test --locked --manifest-path crates/domain/Cargo.toml \
  denied_conversation_stops_admission_before_queue_worker_and_budget
```

The HTTP fixture covers direct grants, a live project role, insufficient and custom authority, cross-project access, issuer expiration and demotion, cold recovery, and grant withdrawal on SQLite and local workerd. It also checks that denied directory requests carry the same private cache policy as successful requests. Its profile fills the directory and one agent's grant inventory, checks both overflow responses, then measures ten successful directory lists, ten project lists with no visible agents and ten denied conversation checks. Pass `--cli` with the built `tix` executable to also exercise grant, inspection and revocation through the CLI against SQLite.

On the local macOS development host, the profiled fixture recorded the following elapsed times, including HTTP and fixture signing:

| Host | Fill 256 agents and 256 grants and check overflow | 30 signed reads |
| --- | ---: | ---: |
| Native SQLite, debug build | 2.750 s | 0.158 s |
| Local workerd, release Wasm | 4.494 s | 0.209 s |

Use Chrome with two isolated browser contexts to verify that a visitor sees
the agent only between grant and revocation on SQLite and local workerd.
The fixture signs requests with synthetic accounts.

```sh
PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 python -B qa/iam_agents_browser.py
```

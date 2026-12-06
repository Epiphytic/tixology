<a name="agent-ticket-workflow"></a>

# Agent tix workflow

Draft for approval, tracked by Beads epic tixology-7o6. This document describes intended behavior.

## Purpose

The README should explain how an agent starting with only its profile finds authorized work, retrieves specifications, rules and recorded decisions, and leaves a record for the next agent. Delegation connects identities, assignments and decisions in an auditable chain.

## Claim and resume

The configured profile identifies the project, service and signer. The primary command is `tix --profile my-agent claim-next`. Accept `next-task` as an alias. In one serialized operation, resume an existing live, still-authorized claim in this project before claiming the next eligible tix. Mark resumed claims and instruct the caller to verify status. For multiple prior live claims choose the oldest, breaking ties by tix ID. Respect readiness, dependencies, assignment, read and claim. Return structured tix, lease, relevant decisions and rules, effective permissions and instructions. Include the project spec ontology and follow declared spec references transitively within the service, checking read permission at each hop. Deduplicate cycles. Bound traversal and paginate authorized context without silently truncating. Inaccessible references must never reveal protected content. Show subagent creation instructions only where onward delegation is available.

## Subagents and identity

Support provisioning workers for an assigned tix or a queue. For example, `tix subagent new --project P --parent T --tix ticket.json --newkey` creates a direct child tix and assigns it to a fresh Nostr key. Accept stdin with `--tix -`. Provide repeatable scoped action/root grants for queue workers or additional authorized access. The assigned child normally receives project read and tix write and claim. Each action and its onward delegation must fit the issuing chain. Grant onward delegation by default where issuable. With `--nogrants`, issue privileges without onward delegation throughout the requested grants. Enforce this on the service. Reuse chain revocation and expose an authorized subagent revoke command. A failed or retried provisioning operation must not duplicate tix or identities or leave usable partial grants.

Give each child process an explicit keychain profile reference via an environment variable or explicitly selected workspace pointer file. Explicit CLI selection overrides environment, which overrides the selected file. Fail closed on an invalid selection. Never implicitly load identity instructions from an untrusted checkout. The pointer contains a reference and expected public identity. Verify the signer matches. Keep raw secrets out of handoff files, stdout and child environment. This supports cooperative agents sharing an OS account. Separate OS accounts or isolated keychains are required when agents must be prevented from opening each other's credentials.

## Suggestions and review

A readable target with scoped suggest accepts a proposal for a tix or ontology edit. Creating a follow-up requires read and suggest on the parent and proposes a direct child. Record author, proposed change and base revision. Queue membership never makes a suggestion claimable. Read plus either write or independent approve authorizes review at each affected target (parent for creation). An approve-only reviewer can accept or reject another principal's proposal. Disallow self-approval. Review alone confers no direct edit, assignment or delegation. Revalidate reviewer permissions, target scope, base revisions and normal mutation constraints at application. Reject stale proposals without applying changes. Apply approval, mutation and audit entry atomically and idempotently. Record proposer, reviewer, outcome and resulting revision. Leave an approved follow-up unassigned until explicitly assigned or claimed.

Expose authenticated API operations to propose, list, inspect, approve and reject. Provide corresponding CLI operations including `tix approvals list`, `tix approve ID` and interactive `tix approvals` showing diffs and outcomes within scope.

## Event-driven workers

One-shot claim exits cleanly when no work is available. Wait mode for claim and approvals subscribes to authenticated project WebSockets, checks authoritative state after subscription and after reconnect, and rechecks eligibility on wake. Notification content and delivery respect current privileges. Multiple contenders for the same tix or proposal can produce only one successful transition. Support readiness changes caused by completion of dependencies, approval, reassignment and lease expiry. Verify both SQLite and Cloudflare hosts.

## Agent integrations and project naming

Codex, Claude Code and Antigravity integrations use documented host mechanisms to invoke one common authenticated tix-update command with project, tix, turn identity, comment and optional explicit state transition. Bind to the originating claim. Deduplicate repeated delivery, retain pending updates for transient failures, and surface rejected updates. End-of-turn alone never implies completion. Document installation and demonstrate each host's actual hook invocation. When initializing a project, suggest the hostname and final two components of its project directory (example: host atlas and directory /src/repos/tixology produce atlas/repos/tixology as display name). Persist the selected name; explicit override wins.

## Approach and verification

Extend the existing authorized claim queue, tix handoff and watch services. Keep mutations on the authenticated request path and use WebSockets for wakeups. Polling adds idle requests and delays. Giving every reviewer write would also grant direct mutation. Preserve the lightweight Rust hosts and native keystore.

Use red-first Rust tests, cross-host contract tests, CLI transcripts and measured queue/context workloads. Include a four-worker race, blocked dependency becoming ready, reconnect during approval, duplicate hook events, revoked reviewer and delegated signer, stale diffs, inaccessible specs and simultaneous claims by one identity. Validate documentation examples and reconcile specification and history ontologies. Track implementation phases in Beads and use isolated Sol worktrees and Claude auto review.

### Failure and retry contracts

- Before provisioning, persist an operation ID and deterministic keychain entry name locally. Create or reopen that entry and verify its public key before sending a request. Bind server-side idempotency to issuer, operation ID and request digest. Commit assignment and grants together; retrying after loss of the response recovers the same result. A local key without committed server grants can be safely reused on retry.
- With no tix input, provision queue access for the new signer under explicit repeated action/path pairs. Require actual delegable authority for every requested pair and reject the entire request on excess scope.
- Use typed proposals for tix fields, child creation and scoped RDF changes. Reject changes to authority, identity, audit or lease fields. Check the target revision for edits, parent revision and vacant child identity for creation, and every affected ontology revision for RDF changes. Store proposal outcomes in the project audit history.
- Bind updates to the original lease incarnation and signer. Reject updates after expiry, release or reassignment. Deduplicate by signer, tix, claim and host turn ID. Arm the host timer at the next relevant lease deadline even in the absence of writes.
- Resolve references using service-local project and spec IDs. Only traverse explicit spec links. Opaque context cursors bind the caller, project, claim and graph revision. Reauthorize each page and require a fresh traversal after a graph revision change.
- Extend the action encoding with distinct unused bits for suggest and approve; preserve existing bit meanings and explicit grants. Deployment authority and project root issuance must support both new actions. Cover defaults and independent delegation on each host in tests.
- Resume the same lease incarnation and token for the authenticated holder. Processes using the same signer share its claim. Store the token in the local protected credential store, with a non-secret claim reference for the hook. Never include it in comments, logs or another signer's handoff.
- At approval, recheck that the proposer still has read and suggest for the proposal's targets. A revoked proposer or revoked authorization chain cannot supply authority for a pending change. Record the failed eligibility check without applying the proposal. The self-review restriction compares signer identities. A parent may review its child's suggestion, as required by the follow-up workflow; related keys do not establish independent human oversight.

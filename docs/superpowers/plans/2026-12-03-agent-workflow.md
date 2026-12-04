# Delegated agent workflow implementation plan

**Goal.** Give fresh agent sessions enough authorized context to finish tickets, propose follow-ups, and collaborate with dedicated reviewers.

**Architecture.** Put authorization and transitions in the shared Rust domain used by SQLite and Cloudflare. Authenticate existing HTTP and WebSocket entry points. Keep native signing keys and lease credentials in protected client storage.

**Spec.** See [the approved workflow](../specs/2026-12-03-agent-workflow-design.md).

## Implementation and tests

- [x] Extend authority, proposal storage and API. Start with denied read-only suggestions and disallowed direct writes by standalone reviewers. Verify atomic approval of a child task, stale and revoked proposals, duplicate decisions, audit attribution and scoped subscriptions.
- [x] Extend task claiming and provisioning. Red tests cover resumed identity, multiple workers racing, recursive scoped spec links, capability-dependent instructions, retry after lost provisioning response, queue-only workers and grants disabled. Exercise native SQLite and workerd.
- [x] Wire named CLI commands to these operations. Test explicit profile precedence, stdin ticket input, rejection on wrong signer, host-derived project default, approvals list/review and interactive choices. Subscribe before checking on an empty queue and recheck after reconnect. Timed concurrent tests must distinguish an actual wakeup from busy polling.
- [x] Add a common authenticated turn-update interface. Bind updates to the original claim, deduplicate host turn identifiers and store the resulting state change alongside the comment. Test duplicate delivery and reassignment.
- [x] Install plugins and hooks in clean Codex, Claude Code and Antigravity directories. Run real fresh Codex and Claude Code sessions on a small project with scoped fixture keys. Inspect server history for a worker proposal, another signer's approval, and follow-up completion. Exercise available context cleanup only after durable completion. Test a fresh process per ticket when the host cannot clear context directly.
- [x] Document **predetermined workflow** (prebuilt ticket tree and dependencies) and **dynamic worker pool** (idle workers watch for eligible work; reviewers admit new proposals). Provide runnable commands, profile workloads, reconcile ontologies and open a PR.

Each phase starts with a failing regression followed by minimal implementation, formatting, targeted and cross-host verification and Claude auto review. Keep work isolated and integrate tested commits promptly.

Review assertions include independent action bits and root grants, oldest-claim tie-break and keystore-bound lease, cursor replay across identities/revisions, graph edits with stale or revoked authority, every-or-none provisioning scope and a failing identity pointer. Verify both host-derived and explicit project names. Confirm hooks retain transient failures and that an ordinary turn end keeps the ticket open.

## Credential lifecycle and verification

The implementation also journals managed worker identities and lease references before writing OS credentials, tracks host process identity, and collects completed or expired leases and orphaned worker keys. See [the verification commands](../../../qa/README.md#agent-workflow-verification) and [the worker loop](../../../integrations/agent-turn/README.md) for reproducible host tests.

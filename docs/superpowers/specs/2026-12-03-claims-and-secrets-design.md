# Claimed ticket revisions and scoped secret managers

Design for the SQLite and Cloudflare hosts, CLI and worker hooks. The acceptance cases below specify future behavior.

## The work a claim covers

An agent starts work with claim-next. In one transaction the backend selects an eligible ID, acquires its lease, then reads the ticket and the revisions of the specifications used to assemble context. Authorized readers can still inspect the ticket. A resumed worker sees its last acknowledged revision, pending changes, and unread comments. Completion records the exact input revision and referenced spec versions.

The holder needs current write authority to edit the ticket. A parent or grandparent on the delegation chain used to authorize the claim may propose an in-place revision with current write authority. Preserve the chain used at claim time, and revalidate it on each privileged action. A grant through another branch does not establish ancestry. An edit includes dependency, assignment, and other changes that affect execution. Imports, bulk operations, approvals, and API writes enforce the same rules. Freeze the effective spec context for this claim. Adopting later specification changes requires a ticket revision.

The holder keeps the lease when a parent proposes a revision. The effective revision stays available alongside the proposed diff. An acknowledgment names the exact pending revision and current lease. A newer proposal supersedes the previous pending revision. While any revision is pending, completion fails. An edit based on stale state fails and returns the current revision. Completion checks the active lease, ownership, acknowledgment and current revision in the same transaction as the completion record.

A peer writer may append an informational comment. Each comment has an author, sequence and ticket ID. Appending a comment leaves the revision unchanged. A worker hook retrieves comments after its last consumed cursor on wake or reconnect and deduplicates by ID. Comments cannot change instructions, grant permissions, or run commands.

A peer must acquire the ticket before changing its contents. Ordinary claim cannot displace a live holder. Explicit force takeover requires the incoming agent's read, claim and write permissions at that ticket. Record both identities, the handoff, and any assignment change. Atomically rotate the lease generation and bearer token. Present pending changes to the incoming worker for acknowledgment. Old heartbeats, writes, acknowledgments and completions fail. After expiry a new eligible worker may use ordinary claim. Keep previously completed revisions queryable.

## Who can supply a secret

A parent can designate a manager by its own npub anywhere within the parent's delegated secrets-management scope, including a task subtree, project, or deployment root. Ordinary worker delegation alone cannot confer this authority. A durable designation defines the references a manager may provide. A renewable checkout identifies the manager process currently serving one (scope, reference) pair. Managers can claim any subset of their authorized references. Only one checkout per pair is active. On expiry or explicit handoff another authorized manager at the same scope can acquire it. Each acquisition changes the generation. Revoking a designation or an intermediary grant invalidates dependent checkouts.

Resolve each reference independently to the nearest ancestor scope with a designation for it. A closer designation reserves the reference even when its manager is offline or denies a request. Only withdrawing the designation permits inheritance to resume. A scope may explicitly block an inherited reference. Thus a project can override a root deployment credential while still inheriting the root registry credential. Secret access requires a valid worker claim and the manager's recipient policy for that npub. Possession of a task reference alone cannot authorize issuance.

## Request, delivery and local custody

Claim context includes the redacted catalog of permitted references, purpose, availability, selected manager npub and lifetime policy. The manager privately holds its trusted, versioned recipe ontology. Recipes select fixed CLI invocations, file reads or API operations, including Vault lookup and STS minting. Encrypted literal values may also be used. Only an authorized manager operator can install executable recipes. A worker or imported graph supplies references, never executable commands or provider coordinates. Issuance follows these recipes without model participation.

On demand or pre-emptively, bind issuance to deployment, ticket, worker npub, worker lease generation, reference, selected manager npub, checkout generation, request ID and expiry. Sign requests and verify authority before invoking a provider and again before delivering the result. Reconnects reuse the request ID. Deduplicate retries within their validity window. If a provider cannot deduplicate and its result is uncertain, report the uncertainty rather than minting again automatically.

The manager signs a recipient-encrypted envelope containing the binding fields and the complete value or key-value bundle. Use signed Nostr events with NIP-44 v2 and published test vectors. The WebSocket carries ciphertext. Audit request and issuance outcomes with identifiers and timestamps. Exclude plaintext, bearer lease tokens, provider output and executable recipes from logs, task context and hooks. Long-term Nostr encryption keys have no forward secrecy. See [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md).

A per-worker local process owns the ciphertext cache in RAM across CLI invocations. Require the worker identity for retrieval and use the keychain for decryption. Deliver plaintext to the intended local consumer only for use. Prefer a child process consuming it directly so normal operation keeps secret values out of agent transcripts. Application code does not persist secret material or envelopes. Process exit drops the cache. After restart, request fresh delivery.

Verify the signature, recipient, binding, authorization, generations and expiry **before** comparing duplicates. For two valid deliveries for the same reference and claim, keep the complete bundle with the later expiry. Keep the existing bundle on a tie. Never combine fields from different deliveries. A replacement manager or worker generation invalidates old bundles regardless of their expiry. Bound use by the earliest of credential, lease and checkout expiry. Check current authority on use and fail closed if that cannot be established. Evict on completion, expiry, takeover, revocation and worker shutdown. Hooks and subsequent garbage collection retire orphaned managed key and lease handles. Revoke already-issued credentials where supported. Providers control the expiry of credentials already delivered to consumers.

## Approaches considered

Acknowledged in-place edits retain the worker and its progress. Mandatory parent takeover would restart ownership for every correction. Per-reference designations permit several providers within one subtree. A single manager per subtree would also have to proxy unrelated credentials. Exclusive checkout with generations makes takeover observable. Allowing concurrent providers for one reference would leave manager selection ambiguous.

## Acceptance cases

Run host contracts against SQLite and local workerd with distinct signer identities, a controllable clock, a fake provider and a controllable transport. Include the following cases in the implementation plan.

- Race two claims and a ticket edit. Exactly one worker acquires the lease and sees the snapshot corresponding to the committed acquisition.
- Race a parent edit with completion. Completion either records the prior revision before the edit or waits for acknowledgment of the exact new revision. Reject stale acknowledgments, revoked ancestors, peer imports and approvals that would change a claimed ticket.
- Force a takeover while a worker is executing. The displaced identity cannot complete or use cached credentials. Unread comments survive reconnect and leave the work revision intact.
- Resolve root, project and task overrides for different references. Exercise blocked inheritance, offline closest manager, explicit withdrawal and intermediary revocation. Race two checkouts at one scope and observe one winner.
- Hold issuance at the provider, transfer the worker lease or manager checkout, then release the result. Drop the stale response, even if it expires later. Repeat with a replayed request and a disconnected worker.
- Deliver two valid bundles in both expiry orders, repeat an equal-expiry delivery, and change generations. Verify the complete winning bundle, deduplication, eviction and denial after expiry.
- Run a real worker session with a canary credential consumed by a child command. Inspect ticket and ontology exports, captured agent transcripts, logs and application files for leakage. Kill the worker and verify orphan cleanup on a subsequent run.

The implementation plan should choose database layout, RDF terms, CLI spelling and local IPC based on existing interfaces. Benchmark claim contention, catalog resolution by tree depth, cache use and reconnect delivery before setting limits.

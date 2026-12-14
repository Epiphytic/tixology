# Running the composable workflow build

[Plan and phase exits](../2026-12-13-composable-workflows-and-federation.md) · [Importable Beads records](tickets.jsonl) · [Provider contract](delivery.md)

## Start and reconcile

The coordinator owns admission. Use the existing supervised workflow until a
replacement qualifies. Keep this initiative separate from retained pool claims.
Check the readable forest, active assignments and pending suggestions against
the acceptance conditions before import. Do not create another task for an
existing outcome. Run from the repository root in the enrolled dev project.

```sh
plan=docs/superpowers/plans/2026-12-13-composable-workflows-and-federation
python3 -m unittest discover -s qa -p test_composable_plan.py
python3 qa/composable_trial.py native
python3 qa/composable_trial.py worker
tix import beads /task/composable/ composable-v1 "$plan/tickets.jsonl"
tix ready
printf '%s' '{"mode":"forest","history_limit":0}' | tix export jsonld -
```

Use the same source and path on retry. Compare the returned counts and match
each external ID to its server node via the exported document. Check every
blocking edge, current status and active lease before dispatch. Stop on a
conflict. Never overwrite server edits to refresh the seed. Use signed revisions
for changes. The import admits standalone tasks. It does not enforce roles,
merge checks or package pins. Restrict dispatch to supervised, named IDs and
check the actual workflow status before relying on any transition.

## Execution order

Read left to right within each row. The first ticket waits for all inputs in
column two. The [ticket file](tickets.jsonl) gives each test, role and blocking
edge. The release milestone for each edge is a verified merge to main plus the
producer's qualification evidence. Keep the producer open through that point.

| Work | Inputs | What to exercise on the next work |
| --- | --- | --- |
| A1 inventory → A2 gate → A3 upgrade | Existing supervisor | Run B under the qualified gate beside an ordinary session. Capture attempt IDs from A2. |
| D1 ports → D2 lock → D3 offline install | Existing catalog | Pin the development and review handoff for E. Run the previous pin alongside it on fixtures first. |
| B1 checkpoint → B2 Codex and Claude → B3 other hosts | A3 | Interrupt a disposable B2 build, verify one resume and use the qualified adapters for C. |
| H1 correlation → H2 coverage | A3, D3 | Join A and D receipts immediately. Track later attempts, including failed starts. Mark historical gaps. |
| C1 role admission → C2 budget | A3, B3 | Replay competing schedulers offline. Compare assignments with the supervisor before enabling on G. |
| E1 envelopes → E2 providers → E3 decisions | D3 | Read existing pipeline evidence for this PR and later PRs in advisory mode. Use verified receipts on F. |
| F1 gates → F2 amendments | D3, E3 | Compare shadow decisions with independent review. Use approved policy on G, I and J. |
| G1 merge → G2 release → G3 deploy | C2, E3, F2 | Rehearse failures on disposable targets first. For the next authorized phase release use the existing publisher. |
| I1 replay → I2 trial | F2, H2 | Test one formatting intervention. Keep negative evidence and exercise independent rollback. |
| J1 manifests → J2 sync → J3 install | D3, F2 | Supply a reviewed offline package to the next trial. Keep a known-good local bundle. |
| K1 export → K2 exchange | J3, I2 | Share only the approved test finding across two isolated registries. |
| L1 cycle → L2 recovery | K2 | Run the three-site partition trial while a local build continues. |

Prefer A1, then D1. Prioritize review, integration and recovery over new starts.
A and D have no producer dependency. Coordinate changes to shared fixtures and
the ontology at integration. Start with one fresh worker. After 30 continuous
healthy minutes with observed progress, allow a second independent ticket
within project limits. Leases, heartbeats and repeated comments do not count.
Keep the remaining lanes serialized until measurements justify expansion.

## One assignment

1. Bind the named owner role to an enrolled worker's public key with a scoped
   grant. Record task ID, base, lock or baseline version, generation, attempt,
   operation ID, budget and recovery run ID. Keep identities out of the seed.
   The author signs progress. An independent technical reviewer and ontology
   reviewer check the same head. A separate integrator verifies the merge.
2. Record a failing reproduction, then the smallest change and passing rerun.
   Follow the [qualification matrix](../2026-12-13-composable-workflows-and-federation.md#qualification-and-rollout).
   Compare old and proposed decisions on identical inputs. Promote only after
   agreement or a reviewed explanation and independent activation approval.
   Track eligible trials, actual uses, bypass reasons and failures per phase.
3. Re-read grants, revision and head before each effect. Attach test commands,
   logs, timing, provider references, signed decisions, merge SHA, recovery
   report and cleanup receipt to the tix. Close once after verification.
4. Freeze new admission on a duplicate start, missing receipt, unauthorized
   effect or second Stop without progress. Allow one diagnostic within budget.
   Inspect the durable outbox, provider state and server receipts from the
   independent supervisor. Do not replay an uncertain write or rebuild for a
   lost acknowledgment. Preserve the checkout. Deduplicate incidents by root
   and finding. Restore the previous approved pin, repeat the failed fixture
   and restart with one worker only after reconciliation.

The local trial uses disposable Nostr identities on a loopback host. It checks
signed proposal decisions, self-review refusal, durable outcomes and exact
retries. E3 displays the proposed action, target, ticket revision, base, head,
artifact SHA-256, policy and workflow digests, environment, grant, and expiry
before the simulated reviewer can approve or reject.

The QA harness verifies the E1 decision envelope against the current proposal
and local artifact bytes. SQLite and workerd admit the normal NIP-98 proposal
requests and enforce their existing reviewer grant and revision checks. This
simulation supplies no live enforcement or human approval. External publication
and deployment require separate grants.

The private QA journal commits the authenticated intent before the proposal
request. After a lost reply it reads the host outcome before it can send a
request again. At expiry, a byte-for-byte retry of a previously authenticated
intent can recover a committed receipt by readback only. A competing signed
decision holds a pending operation across journal reopen. The trial checks both
cases and also checks revoked grants, stale revisions, and altered signatures,
artifact names, and digests.

Run `python3 -B qa/composable_trial.py native --artifact-only` for native SQLite
or `python3 -B qa/composable_trial.py worker --artifact-only` for local workerd.
Each run creates five disposable proposals and verifies two durable decisions
and two held conflicts. Omit `--artifact-only` to also run the backlog and
standard proposal exercise.

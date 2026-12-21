# Qualify a human workspace

Use disposable accounts and temporary directories. No customer data,
production project writes, payments or model service are needed. Start
with [the paired browser demo](web.md) to try capture, planning, review
and handoff. The demo uses simulated project state. Use separate devices
and distinct human and agent grants for a real integration.

## Reproduce the checks

Run from the repository root with the local Worker toolchain. Install the
browser test dependencies as described in [web.md](web.md). The optional
Hermes check requires an installed Hermes executable.

```sh
node --test clients/human/*.test.mjs
node clients/human/evaluation.mjs
TIX_TEST_HERMES=1 node --test clients/human/harness.test.mjs
node qa/human_browser.mjs
node qa/human_views.mjs
export PYTHONDONTWRITEBYTECODE=1
python3 qa/human_work.py
cargo test --locked --manifest-path qa/Cargo.toml --test human_mixed -- --ignored --nocapture
python3 qa/human_gates.py
cargo test --locked --manifest-path crates/domain/Cargo.toml --test authority
cargo test --locked --manifest-path crates/cli/Cargo.toml --lib
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
```

The [mixed workflow](mixed.md) covers rejection, revision, expired
authority and approved follow-up. [Gate tests](gates.md) isolate issuer
and destination on two SQLite and two workerd instances, then restart
the destinations. They cover read-only relay denial, replay and withdrawal
during a lease. Legacy tasks without human metadata remain eligible.
Twenty signed reads per case on a local run gave these median times.

| Host | Legacy ticket, 108 bytes | Ticket with estimates, 262 bytes |
| --- | ---: | ---: |
| SQLite | 21.11 ms | 21.04 ms |
| workerd | 6.55 ms | 7.08 ms |

The combined client suite exercised two people competing for a task and
two HIDs competing for one person's time. The SQLite ledgers are real.
The project claim service is simulated. The private profile test covers
partial visibility, a spending limit, consent, losing an acknowledgement,
revocation and subsequent reconciliation. Twenty local MCP reads took
0.20 ms at the median. Browser checks covered keyboard operation and
automated accessibility at both viewport sizes. Spoken feedback still
needs manual verification.

Independent Claude review identified renewal after withdrawal, an
undiscoverable pending reservation after restart and unequal decision
inputs in the evaluation. The regression cases now freeze renewal,
discover unresolved operations and compare identical decline schedules.
See [evaluation](evaluation.md) for six policies over 30 synthetic mornings
and [sync](sync.md) for 30,000 fixture records across three origins.

## Upgrade and rollback

Back up the project database and each private profile separately with
writers stopped. Keep keys in their original custody. Upgrade all service
writers and apply the schema through migration 0134 before using gates.
Verify the agent-only smoke case before opting projects into estimates,
planning maturity or condition policies. Existing tickets need no rewrite.
Start one time controller per person and call `recoverPending` on startup.
Old operations retain their original lookup keys. Use the [award
contract](offers.md) and [sync contract](sync.md) before enabling live
effects. A transport must supply versioned exclusive claims, durable
operation outcomes and authorized ordered changes. Leave effects disabled
where these guarantees are unavailable.

For rollback, disable new offers, automation and claim dispatch first.
Stop relays, revoke delegated sessions and reconcile outstanding operations
with the original controller. Require `ledger.pendingAwards().length === 0`
before downgrading that controller. If access has expired, have an authorized
operator reconcile and fence outstanding claims before restoring lookup
access. Never send a request under a revoked grant. Keep unknown reservations
and replay keys.
Surrender held leases or allow them to expire. Withdrawal blocks work and
leaves a gate in place. Never route gated work to a writer that ignores
those gates. While writes are isolated, check every destination database
with `SELECT COUNT(*) FROM human_condition_gates`. A nonzero count, an
unreadable database or an uncertain result rules out an in-place downgrade.
Do not delete policies to pass this check. Keep the upgraded service while
rolling back clients. If a
server downgrade is unavoidable, isolate writes and restore a compatible
pre-upgrade snapshot only after reconciling subsequent effects and fencing
old credentials and receipts. Otherwise fix forward. A database restore
cannot undo an external action.

# Choose an isolation level for local work

Use a prepared environment to avoid reinstalling dependencies between tickets.
Give each ticket a fresh agent process, a private home and temporary directory,
and a separate signed assignment. The trusted supervisor keeps the provider
ledger, Podman socket, assignment credentials and cleanup authority outside
the runner. Starting a Tix listener alone does not start this supervisor.

## Configure the supervisor

For trusted work in one project, start with independent workspaces. Pass this
`EnvironmentTemplate` to `AssignmentPolicy` in the supervisor.

```json
{"version":1,"minimum":"worktree","allow_sequential_checkout":false}
```

For a sequential queue that can safely share a verified clean checkout, use
a template with minimum `process`, allow sequential checkout and explicitly
request `Process` for each eligible assignment. If either opt-in is absent,
the template defaults to at least worktree isolation. With no template or
other isolation request, existing deployments retain their previous behavior.

To require a fresh container for one ticket, first register
`environment.isolation` as a mandatory label in the project's eligibility
policy and attest the worker session. The [signed eligibility
test](../../qa/eligibility_policy.py) shows the full request sequence. Include
this field in the ticket document.

```json
{"execution_requirements":{"environment.isolation":"container"}}
```

The strongest requirement from the template, operator, worker, secrets,
ticket and explicit request wins. Mutually untrusted assignments require a
fresh VM. Refuse unsupported levels. Process and worktree reuse assume trusted
code. Separate working directories do not protect against hostile processes
running as the same account. The local warm client path accepts only trusted
assignments with no protected secrets or plugins and an approved loopback
model endpoint. A stronger boundary still requires an approved network policy.

For a small pool, pass these example `PlacementLimits` to
`Ledger::configure_placement` with the current timestamp in milliseconds.

```json
{"min_warm":0,"max_warm":2,"max_tasks":20,"max_age_ms":3600000,"max_idle_ms":300000}
```

This allows idle capacity to drain after five minutes. A supervisor must
run reconciliation and verify actual disposal. Limits alone never provision
a host. Configuring placement permanently versions this ledger. Keep a
matching supervisor available for recovery.

## Prepare, reuse and retire

1. Pin the project, trust domain, base image, engine, platform, toolchain,
   policy and dependency digests. Recompute them after a lockfile, runtime
   or policy change. Reject incompatible capacity even when a slot is idle.
   Verify cached material before use and keep the cache outside the checkout.
2. Follow the [reservation and cleanup steps](../../crates/agent-environment/README.md).
   A new container or VM offer requires separate provisioning authorization.
   Recheck the selected slot after claim. Hold custody on a race.
3. Preserve the accepted result before cleanup. On interruption recover
   the exact signed attempt. Never replay a settled turn. Quarantine a dirty
   checkout, an unknown output or an unverified cleanup. Keep any active
   sibling slots intact.
4. Inspect [local placement status](operator.md#check-local-warm-capacity).
   To stop reuse, close admission, reduce both warm limits to zero and drain.
   Verify disposal by generation before retiring each environment. Keep
   ambiguous resources fenced until independently reconciled. For rollback
   to a legacy supervisor use a separate ledger and a new identity.

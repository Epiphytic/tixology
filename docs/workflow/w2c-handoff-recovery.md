# Signed handoff recovery on local hosts

The recovery matrix follows the registered predetermined-tree working profiles
through phase intake, enrollment, builder claim and start, artifact submission
and dispatch, independent ontology and technical reviews, integration claim,
merge readback, and closeout. The gated profile also runs the signed approval
request and decision, a delegated controller hold, integrator checkpoint,
fresh provider observation, controller resume and a claim by a different
integrator. Closeout requires a separate scoped actor. After both grants are
revoked, the controller and closer cannot replay the old requests. The
ungated profile must create zero approval requests and decisions.

At every covered transition, the fixture kills a disposable actor after it sends
only part of the signed request body. It checks the persisted project snapshot for changes.
The delivery actor submits the request and is killed before reading the
receipt body. Builder, ontology, technical, and integration claims run two
fresh requests with the same eligible signer and different operation keys.
The race must produce one success, one conflict that repeats after restart,
and one stored lease. A standby reads the committed handoff and
is killed before it can make a claim. After a killed host restarts, two concurrent
exact replays must return identical receipt bytes. The fixture checks the pin,
revision, task state, ready projection and entire stored project snapshot. It
requires exactly one durable notification for the committed event. The reused
lifecycle fixtures also check that a different reviewer identity can retrieve
the exact submitted patch and that changed provider evidence is refused.

Run the harness with prebuilt local preview hosts and the disposable signer.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/workflow_handoff_recovery_matrix.py \
  --native-bin /path/to/tixology-native \
  --worker-config /path/to/prebuilt-local-wrangler.toml \
  --signer /path/to/tixology-sign
```

Either host can run on its own. Select `--gate enabled` or `--gate disabled`
to run one profile. The Worker configuration must reference a local prebuilt
shim and omit its build command. Build both hosts with
`--features workflow-role-preview` and the disposable fixture's qualification
binding from `qa/workflow_lifecycle_first_event.py`. Set
`TIXOLOGY_LIFECYCLE_WORKING_ROLES=1` and set
`TIXOLOGY_LIFECYCLE_TASK_APPROVAL_SUCCESSOR` to the digest of `SUCCESSOR` in
`qa/workflow_approval_enabled_lifecycle.py`.

The durability comparisons exclude the authentication event consumption ledger.
An incomplete request cannot enter the signed write transaction.
Separate notification rollback fixtures exercise storage failures during
artifact commit, integration and closeout. Hold, rework and changed-head
continuation have their own signed fixtures. This matrix exercises the
registered preview paths and local provider evidence. Historical remote
branch protection and merge-actor provenance require separate evidence.

## Attest a staged phase child's integration

The signed phase coverage route accepts terminal evidence from phased
coordinator and other registered staged working workflows. The tix must
have an accepted owning phase recorded at pin time. The migration imports
the recorded owners of existing phased coordinator pins. An original ownership
record is required for existing staged pins to qualify for this attestation. A
child retains its recorded owner when a nested phase is created or accepted later.

The phase reviewer names the exact child revision and the recorded integration
and closeout event IDs. Use attempt 1 for staged workflows, which record
rework in the same working ledger. The proof requires both independent
child approval receipts for the exact integrated artifact. The delegated
phase coverage signer must be independent of the phase and child
participants, including earlier rounds, proposal intake and integration
recovery observations. A coverage receipt records this evidence without
advancing the child or phase. Legacy and staged child records share the same
signed manifest, receipt key, phase review epoch and 32-child bound.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/workflow_staged_phase_coverage.py \
  --native-bin "$NATIVE" --worker-config "$WORKER" --signer "$SIGNER"
```

Build the preview hosts with the staged working role flag and the phased
coordinator build binding documented in [the phased package guide](phased-coordinator.md).

On schema 88, the disposable signed fixture completed phased coordinator and
ordinary staged working coverage in 51.86 seconds on native SQLite and 72.69
seconds on local workerd. Each profile exercised exact receipt replay after
restart, an unfinished child, a wrong receipt, an obsolete phase epoch, a
later nested phase, direct and delegated participant refusal, and storage
guards. The legacy signed coverage fixture also passed on each host.

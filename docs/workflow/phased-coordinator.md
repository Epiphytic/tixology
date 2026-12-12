# Phased coordinator preview

The [versioned Turtle package](../../crates/workflow/packages/phased-coordinator.ttl) implements the tix lifecycle for an accepted phase. Select it with the exact digest `ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d` when explicitly pinning an accepted implementation tix on a qualified preview host. The package has its own workflow IRI, `https://tixology.dev/workflows/phased-coordinator`, and version `0.1.0-preview`. This admission is staged. It requires a build qualified for the exact package digest, the reviewed source bytes and a signed qualification binding. Predetermined-tree and suggestion-pool pins keep their original workflows.

The [phased coordination procedure](../task-loop.md#phased-coordinator-approach) records the local and shared placements, the fresh worktree and conversation per implementation tix, and the pilot's single builder slot. The [dev pilot PR](https://github.com/Epiphytic/tixology/pull/47) records the initial A1 claim and first review handoff in dev phase comments 127 and 128. Signed `rdf-publication` comments 134–135 record independent review of `fe9f9a81d3b002d40a5e464cb60e75b9da7f4b73`, 142 records the post-merge hold, 144 records A1 completion and A2 release, and 145 records the stop in dispatch. That history anchors the coordinator's retained slot and the separate exact-revision review. [Reviewed A1 change](https://github.com/Epiphytic/tixology/pull/46) The replay below exercises both placements and the one-slot policy with disposable signers. It does not measure production queue latency or token usage.

## Adapter mapping

| Step | Phase-local delivery | Shared delivery | Verified reference |
| --- | --- | --- | --- |
| Coordinate | The signer that accepts the closest enclosing phase at pin time acts as the tix's coordinator. | Each enclosing phase has its own coordinator assignment even when its reviewers and integrator are shared. | The accepted phase and live scoped approval grant authorize dispatch of the exact committed artifact. An independent phase reviewer records the dependency review. |
| Approve a follow-up | Use a dedicated approver with a grant scoped to the phase destination. | Use the shared approver with approval grants covering the destinations it actually serves. | Signed staged proposal approval resolves the proposal ID and canonical change digest. It creates a follow-up without selecting a workflow. |
| Enroll and start implementation | Launch a fresh task-bound conversation and linked worktree under the assigned scoped signer. | A shared builder pool creates a fresh task-bound conversation and linked worktree for each assignment. | Signed enrollment verifies the exact tix, selected digest, revision, issuer and claim grant. Start binds the resulting lease generation and event. The worker launcher supplies conversation and worktree isolation. |
| Review code | Use independent ontology and technical reviewers with grants in the phase. | Designate the independent shared reviewers with project or branch grants that cover the task. | Review binds the enrollment event, current revision, committed patch digest and head, and live review lease. Technical approval also names the ontology approval. |
| Integrate | Assign a dedicated integrator with a task-scoped grant. | Reuse the integrator for the target branch with a separate task-scoped authorization and lease. | A separate maintainer authorizes the reviewed PR and ref. The integrator records the verified merge with the exact authorization, lease event, generation, target, reviewed head and merge commit. An independent closer names the resulting integration event. |

The same bounded transition vocabulary governs both placements. Grant scope and the designated signed actor determine which route a role may use. Proposal approval is separate from code review and integration authorization. The capacity gate permits one simultaneous builder lease for tix pinned to this profile per recorded owning phase. The claim transaction checks the current builder stage and effective lease expiry, so retiring a lease at artifact handoff or letting it expire releases the slot. Replaying the same signed operation with a fresh request signature returns its original receipt even if the slot is now occupied by another task. Coordinator restart uses the same phase signer and reconstructs state from signed readback. The wider ready queue, worktree and conversation supervision, and a change of coordinator identity are managed by the operating procedure.

## Replay locally

Build both hosts with `workflow-role-preview`, working roles enabled, `TIXOLOGY_LIFECYCLE_PHASED_COORDINATOR` set to the digest above, and the disposable build qualification values from [the first-event fixture](../../qa/workflow_lifecycle_first_event.py). Build workerd's local shim with `worker-build --release --locked --features workflow-role-preview` and use a local Wrangler configuration with the build command removed. Set `NATIVE`, `WORKER`, and `SIGNER` to the resulting native executable, local Wrangler configuration, and fixture signer.

```sh
cargo test --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview \
  --test phased_coordinator_conformance
PYTHONPATH=crates/native/scripts python3 qa/workflow_phased_coordinator.py \
  --native-bin "$NATIVE" --worker-config "$WORKER" --signer "$SIGNER"
```

The fixture compares the same signed transition sequence and receipt counts on both hosts. It exercises two sibling tasks for the single builder slot, checks that a scoped enrollment cannot take over a sibling task, refuses stale revisions and lease generations, and replays the exact saved receipts after reopening the local databases. Each delivery path includes separate proposal approval, independent code review, provider integration and task closeout.

At schema 87, the paired replay took 45.99 seconds on native SQLite and 21.79 seconds on local workerd, including host startup, restart, and lease expiry. Each host exercised three capacity tix across two nested phase scopes and replayed six byte-identical signed receipts per delivery placement. The one-slot checks also exercised the SQL storage guards directly. SQLite's query plan searched the phase-slot and task-lease indexes for the capacity guard.

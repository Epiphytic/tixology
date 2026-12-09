# Implementation reviewer registration

The scoped launcher starts the implementation reviewer in a separate signing session. The reviewer checks its signed read access to the pool. It compares the active signer with the role's identity file. After these checks, the reviewer writes the process IDs, user IDs, and start times for itself and its signing session to `review/implementation/listener.json`. Atomic replacement lets the observer read one complete registration.

The observer checks both process identities. If a process has exited or its identity differs, the observer reports an exit. An unreadable identity gives an unknown result. The restart command sends a stop signal only to a verified signing session's process group. A lock permits only one upgraded reviewer to run.

Before the first upgrade, ask the coordinator to identify the active reviewer and its signing session. Compare the actual processes with the scoped launch record. Stop the verified old session before you start the upgraded reviewer. An old registration with only a process ID cannot authorize the restart command to stop a live process.

## Local review intake

The reviewer reads signed task status before it reads comments. It checks the task ID, path, claim state, claimant, and generation. A retained binding outside the pool without a route or a structured review record can return `HTTP 404` with `{"error":"node not found"}`. The reviewer records `pool_task_unavailable` and continues with other candidates. Other failures remain visible. The reviewer checks status again after it finds a possible submission.

If the retained work has a new signed review submission, use the existing coordinator workflow to authorize an exact task route. Use the scoped reviewer identity for that route. A local exit record does not establish review readiness.

## Test on private source copies

Set `pool` to the absolute path of the native pool state directory. Run the commands from the repository root.

```sh
repo=$(pwd)
fixture=$(mktemp -d)
mkdir "$fixture/review" "$fixture/monitor"
cp "$pool"/review/{implementation,restart-role,native_claim_review,phased_evidence,project_routing,review_artifact}.py "$fixture/review/"
cp "$pool/monitor/observe.py" "$fixture/monitor/"
cp "$repo"/integrations/native-pool/{reviewer_registration,slot_capacity}.py "$fixture/review/"
git -C "$fixture" apply --check "$repo/deploy/native-pool/reviewer-registration.patch"
git -C "$fixture" apply "$repo/deploy/native-pool/reviewer-registration.patch"
NATIVE_POOL_REGISTRATION_FIXTURE="$fixture" python3 qa/test_native_pool_reviewer_registration.py -v
NATIVE_POOL_IMPLEMENTATION="$fixture/review/implementation.py" python3 qa/test_native_pool_review_artifact.py -v
```

The tests use simulated process identities and signed responses. They do not start the operational services. The artifact tests create local fixture commits. If your Git configuration signs commits, set `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false` for the artifact test command.

## Check the live result after rollout

Use the existing scoped role launch command to start the implementation reviewer. Check the new registration against both process identities. Wait for a fresh observer snapshot. Check that it lists the replacement reviewer as alive and has no `role_process_exited` alert for that reviewer.

Check the reviewer metrics for the unrouted retained binding. Use an exact coordinator-authorized route and a new signed submission to check ordinary review. Record the signed submission and its matching review receipt. Check that both claims still have the expected owner and generation.

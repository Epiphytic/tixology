# Scoped worker pilot

Run the pilot on disposable native SQLite and local workerd with schema 123.
Each host uses one worker identity and a phase budget of one. The phase
reviewer, ontology reviewer, technical reviewer, integration authorizer,
integrator and closeout reviewer use separate synthetic signers. The
fixture simulates the human decisions. Use the exact phased coordinator
preview package with digest
`ec201a6de1ef4eeecb3c574f26aa5eadb865d65320e1f6d43181126fec346a7d`.
The pilot makes no capacity change after it sets this one-slot budget.

## Evidence and stop conditions

1. Capture one typed bug. Run lint with the scoped worker read grant. Verify
   the missing actual behavior finding. Repair that field and verify a clean
   lint report before pinning the accepted ticket to the workflow.
2. Add the legal prerequisite. Attempt the reverse edge, which would create a
   cycle. Verify the two signed refusals and compare the complete current
   graph with the original readback after each refusal. Stop that retry path
   after the second unchanged result. Use the legal prerequisite as the
   corrected plan.
3. Set a real timed deferral on the prerequisite. Verify a signed claim
   refusal, the deferral receipt and the conditional graph witness while the
   wait is active. Wait until the recorded deadline. Check that the server
   cleared the wait before the scoped worker claims and completes that
   prerequisite. The wait does not occupy a builder slot.
4. Start the managed build under the enrolled worker's signed lease. Make a
   real local Git commit. Verify the submitted patch against the independently
   read Git diff and the signed artifact receipt. Perform distinct ontology
   and technical reviews of that artifact. Use the signed coordinator
   dispatch and the review leases.
5. Authorize the exact reviewed target and acquire the integration lease.
   Squash the reviewed head in the disposable Git repository after signed
   authorization. Verify the parent, tree equality and target ancestry.
   Submit the actual Git objects and observed merge time as simulated provider
   evidence. Reject closeout from the integrator and record a separate
   closeout reviewer receipt.
6. Read the retained workflow receipts, artifact and Git target, and check
   phase and schedule occupancy. Require a completed workflow, empty ready
   queue and zero live workers. During the observation interval, repeat
   those checks without issuing work. Compare the evidence digest with the
   initial checkpoint. These samples record retained evidence, not
   productive activity.

The retry detector uses durable before and after values. A different
request label does not clear an unchanged streak. A real change resets the
count. On reaching the retry limit, the detector remains stopped. The
operator's acceptance of the legal prerequisite permits the next distinct
action. The absolute monotonic deadline still applies to all actions and
reads. A changed observation, signature failure or unexpected result stops
the run. Keep the failure evidence for reconciliation.

## Run the pilot

Use the already built working-role preview hosts, CLI and disposable
signer. Set the qualified build identity used by
`qa/run.py` for the phased coordinator fixture. Use the prebuilt
workerd configuration from that build. Keep Wrangler's pinned dependency
available locally. Use disposable signer material only.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=qa:crates/native/scripts \
  python3 -B -m unittest test_workflow_pilot

PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=qa:crates/native/scripts \
  python3 -B qa/workflow_pilot.py \
  --native-bin "$PREVIEW_NATIVE" --worker-config "$PREVIEW_WORKER_CONFIG" \
  --cli "$PILOT_CLI" --signer "$FIXTURE_SIGNER" \
  --observe-seconds 1800 --interval-seconds 60 --hard-seconds 2100
```

Run both hosts in one invocation and save the JSON Lines in the trial
evidence location. Each host gets its own datastore, signing requests and
Git repository. The checkpoints include real elapsed monotonic time and
the digest of the retained evidence. The fixture removes its temporary
datastores, CLI state, Git repositories and local runtime registry after
both hosts stop. Keep the prebuilt binaries and configuration until the
coordinator has confirmed the run and its cleanup.

For a smoke check, use `--observe-seconds 2 --interval-seconds 1
--hard-seconds 160`. A smoke run can verify the workflow path and cleanup.
The report marks it `smoke_only`. The default 1800-second interval verifies
retained evidence for 30 minutes. The final report records
`qualification=observed` only when both observations reach that interval.
The result provides release-readiness evidence from a disposable trial.
A rollout or scaling decision needs separate approval and qualification.

## Short-run results

The stop-policy tests first failed before the harness existed. Five tests
passed after implementation. They cover repeated unchanged state, a new
attempt label, reset after evidence changes, an absolute deadline and
checkpoint drift. The initial signed smoke stopped the whole pilot when
the cycle retry guard latched. A separate retry guard preserved the stop
on the impossible edge and let the operator continue with the verified
legal plan.

Both signed smoke hosts then passed capture, lint repair, two cycle
refusals with matching current graph readbacks, live deferral and expiry,
artifact verification, independent review, actual local squash and
independent closeout. Each host retained the same evidence across all
three read-only checkpoints. Native SQLite verified its final schema
after 23.079 seconds of pilot time, and workerd after 14.602 seconds.
The retained observations lasted 2.167 and 2.091 seconds respectively.
The final report confirmed the disposable fixtures were removed and
classified the run `smoke_only`.

## Full measured results

The full run used pilot commit
`2f32b87149f2a64e30d10cffc0d1b25168f3bd52` on base `138229fc`.
The pilot script and its tests are byte-identical in rebased commit
`b04fd551c60fa46b118455c2ea4f56c83af426b4`. The retained sanitized
`full.jsonl` has SHA-256
`118a5660111e596918acf9aabf5b8c2de2b5b22f1b2c7d07739cecd875fdf9a6`.

| Evidence milestone | SQLite seconds from pilot start | workerd seconds from pilot start |
| --- | ---: | ---: |
| Lint repaired and workflow pinned | 1.815 | 2.124 |
| Two cycle refusals recorded without a graph change | 2.300 | 2.237 |
| Real signed wait expired and prerequisite completed | 10.177 | 9.977 |
| Submitted artifact verified against Git | 13.854 | 10.896 |
| Independent reviews approved | 16.905 | 11.121 |
| Actual local squash recorded | 19.459 | 11.953 |
| Independent closeout accepted | 20.192 | 12.034 |
| Host stopped and schema 123 verified | 1820.379 | 1812.200 |

Both integrations matched reviewed Git tree
`f187a85866abbaf81b66b09dd94ac16e83883bbb` and patch SHA-256
`2a057bfbc62b5911177d0d3b0f83ba90a9393f621bb038266b00324434d95147`.
The signed terminal workflow and artifact readback, local target ancestry,
empty ready queue, empty stage occupancy and zero live workers passed at
every checkpoint.

| Signed host | Elapsed read-only observation, seconds | Stable checkpoints |
| --- | ---: | ---: |
| SQLite | 1800.164 | 31 |
| workerd | 1800.109 | 31 |

The observation began after independent closeout on each host. Each
host's evidence digest stayed constant throughout its 31 checks. This is
30 minutes of retained evidence after closeout. The actual work and review
milestones are listed separately above.

The full run exited with status 0, reported `qualification=observed` and
confirmed removal of both disposable fixtures. Five guard tests passed.
Claude approved the implementation. The run kept one worker slot per host
and did not perform rollout or scaling. Use these results for the pinned
disposable pilot. A wider rollout needs its own approval and evidence.

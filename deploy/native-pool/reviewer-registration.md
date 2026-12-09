# Implementation reviewer registration

The scoped launcher starts the implementation reviewer in a separate signing session. The reviewer checks its signed read access to the pool. It compares the active signer with the role identity file. After these checks, the reviewer writes the process IDs, user IDs, and start times for itself and its signing session to `review/implementation/listener.json`. Atomic replacement lets the observer read one complete registration.

The observer checks both process identities. If a process has exited or its identity differs, the observer reports an exit. An unreadable identity gives an unknown result.

The launcher checks the user ID, start time, session, and process group for each live registered process. If a registered member passes these checks, the launcher sends a stop signal to the group. The signal also stops review workloads in that group. If the signing session has exited, the launcher can verify the group through its registered reviewer. If the group remains but no registered member passes the checks, the launcher gives a restart error. If the group does not exit within 10 seconds, the launcher gives a restart error. The launcher starts the replacement after the group exits. It then waits for the replacement signing session and reviewer to appear in a new registration. An exit or timeout before registration gives a restart error. The restart lock permits one launcher at a time. The listener lock permits one upgraded reviewer at a time.

On macOS, a group probe can return `EPERM` while the system waits to collect the exit status of the last process in the group. The launcher treats an unknown group state as a group that is still present. If the launcher sent the stop signal, it continues the exit checks within the same 10-second limit. If the exit state stays unknown, the launcher gives a restart error. If no registered member passes the checks and the group state is unknown, the launcher gives a restart error immediately. If this error occurs while the system collects the exit status, try the restart again after the group exits.

## Local review intake

The reviewer reads signed task status before it reads comments. It checks the task ID, path, claim state, claimant, and generation. A retained binding outside the pool without a route or a structured review record can return `HTTP 404` with `{"error":"node not found"}`. The reviewer records `pool_task_unavailable` and continues with other candidates. Other failures remain visible. The reviewer checks status again after it finds a possible submission.

If the retained work has a new signed review submission, use the coordinator workflow to authorize an exact task route. Use the scoped reviewer identity for that route. A local exit record does not establish review readiness.

### Retained work outside the canonical launcher

The display task canary in signed turn 1555 has structured readiness for its current claim and exact artifact. The selected slot still lists a prior task in `active.json`. The current binding lacks `native-review-protocol.json`. The route discovery check requires both the active task and a native protocol record. The retained runtime supplies its enrollment and exit records, but only the canonical launcher writes that protocol record. See coordinator update 1559 on the registration incident.

For a task-scoped handover, propose an admission record to the coordinator and the retained claim owner. Bind it to the existing task, path, claimant, claim, generation, readiness revision, and full artifact SHA. Include the enrolled runtime's identity and exit evidence. Require an independent scoped reviewer to compare the record with the current signed status and structured readiness. Require exact artifact verification and a signed review receipt. Reject stale evidence or a different claim generation. Keep the original claim and checkout in the owner's custody. This proposal requires a supported admission path before use. Keep the canary pending until the reviewer can verify that path.

## Qualify the source files

Set `pool` to the absolute path of the native pool state directory. Run these commands from the repository root.

```sh
python3 deploy/native-pool/preflight-reviewer-registration.py "$pool"
python3 qa/test_native_pool_reviewer_restart.py
```

The first command installs, restores, and reinstalls the source files on a private copy. It checks the signed intake with simulated responses. It also checks exact artifact review with local Git fixtures. It runs the restart tests with the installed helper and launcher before it restores the source files. If your Git configuration signs commits, set `GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=commit.gpgsign GIT_CONFIG_VALUE_0=false` for the first command.

The second command starts and stops disposable process groups with the repository helper. If the test sandbox prohibits `ps`, set `REVIEWER_FIXTURE_NO_PS=1` for both commands. This mode uses fixture user IDs and start times. Process groups, the listener lock, and signals use the operating system. On macOS, the restart test uses a group with an exit status that the operating system has yet to collect. The installed launcher test supplies a persistent `EPERM` result and checks that the launcher does not start a replacement.

To qualify an observer sweep patch on the same baseline, add `--observer-patch /absolute/path/to/observer-sweep.patch` to the first command. Use the reviewed patch for the observer version you plan to install.

## Install or upgrade

Install the [exact artifact review upgrade](review-artifact.md) first. Keep its backup. If an observer sweep upgrade is already installed, keep its backup and qualify the registration upgrade on that baseline. If you install an observer sweep upgrade later, keep its separate backup.

Use the scoped role supervisor to pause the implementation reviewer and observer before replacing their source files. For the first upgrade, ask the coordinator to identify the live reviewer and signing session. Compare the process IDs, user IDs, start times, and process group with the scoped launch record. Stop the verified processes. A legacy registration with only a process ID cannot authorize a stop signal to a live process.

Select a new private backup path and set `backup` to that path. Keep the backup until rollback qualification is complete.

```sh
python3 deploy/native-pool/install-reviewer-registration.py "$pool" "$backup"
python3 "$pool/review/restart-role.py" implementation
```

The installer saves the prior source files before it replaces them. The restart command returns success after signed preflight and registration. Start the observer with its existing scoped signing session launcher. Use the same observer identity and state directory. Check that the observer obtains its lock. Wait for a snapshot newer than the restart. Check that it lists the replacement reviewer as alive and has no `role_process_exited` alert for that role.

Check reviewer metrics for the unrouted retained binding. Use an exact coordinator-authorized route and a new signed submission to check ordinary review. Record the signed submission and its matching review receipt. Check that both claims have the expected owner and generation.

## Roll back

Pause the observer with its scoped role supervisor. Stop the implementation reviewer with the installed registration helper while this helper is still available. Verify that the registered process group has exited.

```sh
PYTHONPATH="$pool/review" python3 -c 'import sys; from pathlib import Path; from reviewer_registration import stop_registered; stop_registered(Path(sys.argv[1]))' "$pool/review/implementation/listener.json"
```

Save the stopped reviewer registration in the rollback evidence directory. Move it out of the listener directory before you use the old launcher. If an observer sweep upgrade followed registration, restore that observer upgrade first. If registration followed the observer sweep upgrade, restore registration first. Keep the observer stopped during both restores.

Set `rollback_backup` to a new private backup path. Restore the saved registration baseline.

```sh
python3 deploy/native-pool/install-reviewer-registration.py "$pool" "$rollback_backup" --restore "$backup"
```

This step restores the exact artifact listener from the registration baseline. To roll back the exact artifact upgrade too, follow its [rollback procedure](review-artifact.md) after this step. Start the restored implementation reviewer and observer with their existing scoped launchers. Check their next registration and snapshot. Check the current signed submissions and their local review receipts.

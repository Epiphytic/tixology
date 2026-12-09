# Hourly build check

The hourly build check uses the existing coordinator, launchd job, and cron
entry. The coordinator uses the existing scoped recovery tools and role
identities. The check reads the result independently.

## Test

From the root of the repository, run these commands.

```sh
/usr/bin/python3 -B qa/hourly_build_supervision.py
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
```

The Python test uses temporary state and local child processes. It checks a
dead worker, a productive successor, a recovery that exits with no effect,
and installation and rollback.

## Install or update

1. Review the change and run the tests.
2. Wait for the existing hourly job to finish. On the first update, the old
   job does not use the new lock. Use a time between scheduled starts.
3. Run the installer from the reviewed checkout as the existing job user.

   ```sh
   state="$HOME/.local/state/tixology/hourly-build-check"
   /usr/bin/python3 -B deploy/hourly-build-check/install.py "$state"
   ```

4. Keep the backup path from the installer. The installer records the
   hashes before and after the update. It saves the available observation
   and health files in the backup. A manual run of `observe.py` uses the
   hourly check lock before it updates `observed.json`.
5. Use the existing launchd job to run the check. This command does not
   stop an active check.

   ```sh
   /bin/launchctl kickstart "gui/$(id -u)/org.epiphytic.tixology.hourly-build-check"
   ```

6. Check `observed.json` and `observed-post.json` for the evidence before
   and after the coordinator run. Read `latest-check.json` for the result
   and the next retry time. Check `recovery-trace.json` for errors and
   gaps in trace coverage. Compare the report at `latest.md` with this
   evidence. Use the same signed roles to examine gaps before a retry.

The observer uses the deployed native pool's selected identities, scope,
and detached receipt reader. It uses exact process and binding evidence.
The observer uses a timestamped command from the live host's transcript or
its signed Git activity. Lease renewal and file modification times do not
show command activity. Missing evidence leaves the check unresolved.

The default approval roles are `implementation`, `operations`, `ontology`,
and `tix`. Verify their coverage and the assigned project role routes before
the first run. Check that the approved Tix CLI runtimes support
`tix trace recovery-report --help`. If a runtime does not support this
command, record the gap in trace coverage with the parent. Use `supervision-config.json` in the hourly state directory
only when the approved role roster changes. Its `approval_roles` field
lists the approved native role directories.

An optional `human_block_author` field gives the public key of the
maintainer who can identify a human-only hold. The observer requires a
current signed hold and the exact signed handoff receipt. The maintainer
uses the line `HOURLY HUMAN ONLY GENERATION` in a signed comment on the
ticket. Replace `GENERATION` with the current generation. Use
`HOURLY HUMAN RESUMED GENERATION` when the hold ends.

When the check stays unresolved, it retries after 5, 15, 30, or 60 minutes
at the next existing cron check. Only one hourly check can run at a time.
The coordinator must compare uncertain writes with signed receipts before
it retries an operation.

## Restore the previous files

Wait for the hourly job to stop. Use the backup path from the installer.

```sh
/usr/bin/python3 -B deploy/hourly-build-check/install.py "$state" --restore "$backup"
```

The restore keeps the evidence from the last run. The backup contains the
observation files from before installation for comparison.

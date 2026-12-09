# Hourly build check

The hourly build check uses the existing coordinator, launchd job, and cron
entry. The coordinator uses the existing scoped recovery tools and role
identities. The check reads the result independently.

## Test

From the root of the repository, run these commands.

```sh
/usr/bin/python3 -B qa/hourly_build_supervision.py
/usr/bin/python3 -B qa/hourly_strict_occupancy.py
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
```

The Python tests use temporary state and local child processes. They check
the configured slots, activity evidence, queue completion, recovery, and
installation and rollback.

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

The check records success when each configured slot has a different live
worker on a different signed ticket. Each worker must show recent build,
edit, test, or diagnostic activity for its current claim and worktree.
Read `evidence` in `latest-check.json` for the verified ticket, claimant,
generation, lease deadline, process ID, birth time, operation, and time.
The check uses seconds since the Unix epoch for those times. It keeps
fractional seconds from the host transcript.

Read `shortfall` for the number of configured slots without verified
activity. A slot can stay open because the queue has too few eligible
tickets. A worker that waits for review or a human decision leaves the
check unresolved. A watchdog use of a result from an earlier version
starts a new check.

The default approval roles are `implementation`, `operations`, `ontology`,
and `tix`. Verify their coverage and the assigned project role routes before
the first run. Check that the approved Tix CLI runtimes support
`tix trace recovery-report --help`. If a runtime does not support this
command, record the gap in trace coverage with the parent.

Use `supervision-config.json` in the hourly state directory for approved
configuration changes. The `approval_roles` field lists the approved native
role directories. The `builder_capacity` field gives the number of builder
slots. Its default value is 3. Set this field to the native pool capacity.

The optional `queue_root` field gives the ID of the existing node at
`/task/`. Use a native read identity with access to that node. The observer
requests a signed export of the full subtree. It reads the signed status of
each ticket, including the root. It checks that the same tickets remain in
the export. When all tickets are complete, the check can report
`queue_complete` and stop dispatch. When the observer cannot verify the
full subtree, an empty ready list leaves the check unresolved.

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

## Set the watchdog schedule

The watchdog uses minute field `2-59/5`. It checks every five minutes.
After a successful check, it waits for the next hour. After an incomplete
check, it waits until the retry time. It uses `launchctl kickstart` without
`-k` to keep an active job running.

1. As the job user, save a copy of the current crontab in a private
   directory. Keep this copy for restore. If the user has no crontab,
   use an empty file for the copy. Stop if the read fails for another
   reason.
2. Set `watchdog_command` to the exact command text after the five
   schedule fields. Include the output redirection. For a new entry,
   use the installed `cron-check.py` and its absolute path.
3. Use `upgrade` for the existing minute-12 entry. Use `provision` if
   there is no watchdog entry.

   ```sh
   /usr/bin/python3 -B deploy/hourly-build-check/watchdog-crontab.py \
     upgrade "$watchdog_command" < "$before" > "$candidate"
   ```

4. Check that the command succeeded. Compare the candidate with the copy.
5. Read the crontab again. If its contents changed, make a new candidate.
6. Install the candidate with `crontab "$candidate"`. Read the crontab
   again to verify the installed entry.

For restore, save the current crontab to a private file. Use the copy
from before the change as `$before`.

```sh
/usr/bin/python3 -B deploy/hourly-build-check/watchdog-crontab.py \
  restore "$watchdog_command" --previous "$before" < "$current" > "$candidate"
```

Compare the candidate with the current crontab. Follow the same read,
install, and verification steps. The restore changes only the watchdog
entry. The script reports an error if it finds multiple watchdog entries
or an unexpected watchdog command or schedule.

Run `/usr/bin/python3 -B qa/hourly_watchdog.py` to test the schedule
changes and retry times with private crontab files and a fake
`launchctl`.

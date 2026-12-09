# Hourly build check

The hourly build check uses the existing coordinator, launchd job, and cron
entry. The coordinator uses the existing scoped recovery tools and role
identities. The check reads the result independently.

## Test

From the root of the repository, run these commands.

```sh
/usr/bin/python3 -B qa/hourly_build_supervision.py
/usr/bin/python3 -B qa/hourly_strict_occupancy.py
/usr/bin/python3 -B qa/hourly_queue_summary.py
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
```

The Python tests use temporary state and local child processes. They check
the configured slots, activity evidence, queue completion, recovery, and
installation and rollback.

To test the signed HTTP path, set `QUEUE_TEST_CLI` to the Tix CLI path.
Set `QUEUE_TEST_OLD` and `QUEUE_TEST_CURRENT` to local SQLite service
binaries from before and after the summary route. Run
`/usr/bin/python3 -B qa/hourly_queue_summary.py`. The test starts two
disposable services and uses fixture keys. It tests a signed 404 and a
signed 403 where separate grants cover all existing task roots. It then
tests a signed 200 after a grant for `/task/`.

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

To use the project queue summary, add `--queue-reader` to the install
command in step 3. Use the approved native Nostr profile and its public key.
The profile must have current READ access to `/task/`. Make sure that the
job user can open the profile without a prompt.

```sh
queue_reader_profile='APPROVED_PROFILE'
queue_reader_public_key='APPROVED_PUBLIC_KEY'
/usr/bin/python3 -B deploy/hourly-build-check/install.py "$state" \
  --queue-reader https://tix.dev.epiphytic.org tixology \
  "$queue_reader_profile" "$queue_reader_public_key"
```

Replace `APPROVED_PROFILE` and `APPROVED_PUBLIC_KEY` with the approved values.
The public key must have 64 lowercase hexadecimal digits. The installer
sets `queue_reader` in `supervision-config.json`. It keeps the other fields,
including `builder_capacity` and `queue_root`. The new observer ignores
`queue_root`. A regular install without this option keeps the configuration
file as it is. A repeat install with the same reader also keeps the file
as it is.

The observer gives the signing session and the request the dev origin and
project. It checks the public key in the same session. The session and
`GET /tasks/queue-summary` have an eight-second limit in total. The request
uses the configured reader. The request uses no builder credentials.

Read `queue` in the observation. HTTP 401 or 403 gives `permission_denied`.
HTTP 404 gives `endpoint_unavailable`. Check that dev has the summary route
if the result is `endpoint_unavailable`. A missing reader gives
`reader_not_configured`. These results leave queue completion unverified.

A valid summary has HTTP 200, the exact scope `/task/`, and nonnegative
integer counts. The total equals the completed count plus the remaining
count. A valid summary with zero remaining includes a project with zero
tickets. The check reports `queue_complete` only when the current host and
role checks agree and there are no unresolved receipts. When the summary
shows zero remaining and some evidence is still unresolved, the operator
checks the existing work and receipts only. Earlier queue results cannot
stop a new check after upgrade.

An optional `human_block_author` field gives the public key of the
maintainer who can identify a human-only hold. The observer requires a
current signed hold and the exact signed handoff receipt. The maintainer
uses the line `HOURLY HUMAN ONLY GENERATION` in a signed comment on the
ticket. Replace `GENERATION` with the current generation. Use
`HOURLY HUMAN RESUMED GENERATION` when the hold ends.

An optional `milestone_assignment_author` field gives the coordinator's
public key. To assign a distinct milestone while structured review is
pending, the coordinator adds this line in a signed comment on the ticket:

```text
HOURLY MILESTONE READINESS_ID MILESTONE_ID TEST_SHA256
```

Use the current readiness turn ID for `READINESS_ID`. Use an ID for the
distinct milestone for `MILESTONE_ID`. Select a direct test for that
milestone. For `TEST_SHA256`, calculate the SHA-256 digest of the UTF-8
output of Python `shlex.join(argv)` with no trailing newline. Use the
argument list of the test command for `argv` without a shell wrapper.

The observer requires one assignment for that readiness. The test must
start after the assignment and within the activity window. It must pass
in the checkout of the current host and show test output. The observer
checks the live process and signed lease again before it counts the
worker. The readiness receipt remains pending.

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

If the installer changed `queue_reader`, its backup records the previous
configuration. Restore that backup to get the exact previous file. If the
install created the configuration file, this restore removes the file.
Backups from a regular install keep the current configuration in place
during restore.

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

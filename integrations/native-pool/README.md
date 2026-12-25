# Verify the native pool capacity change

The native pool monitor and sentry run from a private state directory. The
patch applies to the existing `observe.py`, `sentry.py`, `health_signals.py`,
and `test_health_signals.py` files in that directory.

A tix that has been open for at least three minutes can cause a queue wake.
The observer first checks for a verified idle slot. It uses the slot's
selected signer to read the tix in its latest local binding. A matching
live generation counts as occupied. A completed or signed released
predecessor and a live, unchanged claim wait establish idle capacity.
Missing or mismatched evidence gives an unknown result.

The observer checks the signed ready list with the same idle slot signer.
It keeps only ready tix that match monitored open tix. It uses the last
task path to read the next page. A failed ready read gives no evidence
for a queue wake from that slot. The sentry repeats the idle and signed
ready checks before it uses a queue alert. The periodic process, lease,
and review checks continue.

A host receipt records the process user ID and start time. The observer
reports a live host when the current process matches this identity.
A terminal receipt or a missing process reports an exit. An old receipt
for a live PID gives an unknown result when it has no process identity.
The same result applies when the process check cannot read the identity.

The reservation check can accept an earlier receipt without a process start
time. The protected enrollment and the current process chain must identify
the host. The signed lease must match the binding.

A coordinator reservation identifies a separate checkout and loop for a
slot. The observer reads the protected reservation, binding and running
receipt. The enrollment registry must identify the exact binding and the
Git directory by device and inode. The observer checks the broker,
launcher, host, checkout and host binding. It also checks the process
chain from the launcher to the broker. It reads the claim with the
selected slot signer. The claim must match the
signer and generation in the binding and have an active lease. The observer
reads the local evidence again before it reports the slot as occupied.
The sentry checks the reservation on each cycle with a current observer
snapshot. It uses the reserved worker's output files for its silence check.
For an unverified reservation, it reports `coordinator_reservation_unverified`.
It suppresses exit and missing supervisor alerts from canonical slot
records for that reservation.

The hourly observer uses the same reservation check. It also reads the
records for earlier claims. A second host in the reserved loop or broker
process group makes the host state unknown. An unverified reservation gives
unknown capacity. This includes hosts with checkout registration disabled.
The coordinator keeps custody of the slot.

## Check the Slot 2 reservation in dry mode

For local verification, run the fixture tests.

```sh
python3 -B -m unittest discover -s qa -p test_native_pool_slot2_qualification.py
```

For an authorized read on the pool host, use the installed guardian and
its no-prompt Tix session. Use a destination slot outside the guardian
roster. Supply the tix ID and its canonical task path. Supply the sequence
of the coordinator's turn on that tix. Supply the full claim generation
of the retained binding.

```sh
tix pool slot2 qualify \
  DESTINATION_SLOT TICKET TASK_PATH COORDINATOR_SEQUENCE HISTORICAL_GENERATION
```

The legacy Python module `integrations/native-pool/slot2_qualification.py`
remains available for Python callers such as `slot2_operator.py`.

The command prints a JSON object with `mode`, `status`, and `blocker`.
Read `blocker` for the first check that could not proceed. For example,
`guardian_unavailable` identifies missing installed guardian evidence.
`no_eligible_ticket` identifies an exact tix absent from the scoped ready
list.

The command reads the reservation from Slot 2. It checks that the
canonical and destination enrollments sign with the reserved public key.
It compares the ready row with the exact tix, path, and assignee. It reads
the tix status and the turn from the configured coordinator. That turn
identifies the coordinator's record for inspection.

The command checks the process IDs from the retained exit record. It
checks the process groups from the two `supervisor.pid` files. It checks
the destination checkout's Git directory and Git common directory.
It reads the original turn journal in place and checks for a pending
update for the retained claim. It reads the separate idle predecessor's
signed status and detached receipt. The receipt must agree with the
current detached view. The command repeats the signed and local reads
before it returns. Missing, changed, or unreadable evidence leaves the
reservation in effect.

`exact_start_unsupported` means that these dry checks passed. The
operator command has read access only. The native claim wait uses
`claim-next`, which can select a different tix. The coordinator keeps
custody.

A future start test requires a separately authorized native launcher
that selects the exact tix. Repeat the checks in the launcher at
admission. Use `launch_once` to record the attempt before launch. Refuse
a second launch when the attempt record exists. Use the actor's own
signed read to verify the immutable server receipt for that exact start.
Match the tix, actor, operation, and new claim generation. Compare that
generation with the signed status and the new checkout and worker
records. Keep the attempt record and original pending journal if the
response or receipt is missing. The existing detached release receipts
apply to the earlier release.

### Supervise one exact pilot

The local operator uses the exact acquisition from PR 223 and the
private binding from PR 224. The test uses independent Git checkouts,
local journals, a mock broker, and the agent-turn one-shot launcher.

```sh
python3 -B -m unittest discover -s qa -p 'test_native_pool_slot2*.py'
```

The dry command accepts `--proof`. A qualified result includes a digest
and the version of the exact ready tix. Give the operator the digest
and the sequence of a later signed coordinator comment on that tix.
The comment must contain this object.

```json
{"protocol":"slot2-exact-start-v1","proof":"<dry digest>","operation":{}}
```

Set `operation` to the full [claim-exact operation](../../crates/cli/README.md#bind-an-exact-claim).
Use the version from the dry proof. Use a new operation ID for each
request. The operator reads the complete dry evidence again. It reads
the coordinator comment separately. A later coordinator turn stops the
request. An empty exact ready result stops a new acquisition.

The local entry point is `supervise` in `slot2_operator.py`. Use
`BrokerSession` for the destination commands. The caller supplies an
unbound signing session, an installed launcher, and a finite pilot
command. Start the operator directly under the destination broker. The
operator uses that broker for destination reads, claim acquisition,
binding confirmation, and the pilot. The destination must be outside
the ordinary builder roster. Its Git metadata and activity state must
be separate from the retained Slot 2 records.

If the acquisition response is lost, call the operator again with the
same inputs. It checks the private operation journal and sends the
same operation to `claim-exact`. The broker holds the lease token. The
operator checks the private binding, signed enrollment, lease status,
and effective revision before it starts the pilot.

The destination records a launch attempt before the one-shot opens a
host. The operator checks the SessionStart receipt and the exit receipt.
It checks the process IDs and signed lease again. A retry can read back
the same attempt. A missing receipt or a live process leaves the attempt
unconfirmed. The operator refuses a second launch in that destination.

#### Prepare a deployment

Install the PR 224 CLI and the reviewed agent-turn package in the
separate destination. Provide a managed checkout enrollment for the
reserved signer and a clean destination credential inventory. Verify
that the enrollment selects the reserved signer inside the no-prompt
broker. Enrollment that creates a different signer does not satisfy
the Slot 2 proof. Verify the approved launcher and host package before
adding an operator entry point on the pool host. Keep the ordinary
guardian and scheduler out of this entry point.

The current acquisition API checks the task, signer, grant, version,
and prior generation in the claim transaction. The local operator
uses the signed coordinator comment for authorization. To enforce
withdrawal in that same transaction, the service needs a request
record that the claim transaction can check and consume by operation
ID. A service read of the acquisition by operation ID would allow
independent reconciliation without replaying the claim POST. The
current signed enrollment read verifies the live claim and grant.

## Install and restore monitor files

Use `monitor.patch` for the original three-slot monitor. Use
`monitor-roster.patch` for the monitor that reads `builder-roster.json`.
The roster monitor uses the installed `builder_roster.py` in the pool
directory. It checks all configured slots.

The coordinator installs the monitor and hourly observer from the same
reviewed revision. Install the hourly observer with
`deploy/hourly-build-check/install.py`. Record the backup directory.
Stop the monitor and sentry before a monitor install or restore.
Keep the hourly schedule.

Set `monitor_dir` to the private monitor directory. Set `monitor_patch`
to the absolute path of the patch for that layout. Run these commands
from the reviewed repository.
The Git ceiling stops Git from using a repository above the monitor directory.

```sh
repo=$(git rev-parse --show-toplevel)
monitor_dir=$(cd -P "$monitor_dir" && pwd) || exit 1
backup=$(mktemp -d)
for name in observe.py sentry.py health_signals.py test_health_signals.py slot_capacity.py native_pool.py supervision.py; do
    if test -f "$monitor_dir/$name"; then
        cp -p "$monitor_dir/$name" "$backup/$name" || exit 1
    fi
done
(
    export GIT_CEILING_DIRECTORIES="${monitor_dir%/*}"
    git -C "$monitor_dir" apply --check "$monitor_patch" &&
        git -C "$monitor_dir" apply "$monitor_patch"
) &&
    cp "$repo/integrations/native-pool/slot_capacity.py" "$monitor_dir/" &&
    cp "$repo/deploy/hourly-build-check/"{native_pool,supervision}.py "$monitor_dir/" &&
    python3 -B "$monitor_dir/sentry.py" --test
```

Record the value of `backup`. Start the monitor and sentry after the checks
pass. For restore, copy the saved monitor files from `backup`. Remove each
of the three added modules that has no copy in the backup. Use
`install.py DIRECTORY --restore BACKUP` to restore the hourly observer.
Start the restored monitor and sentry.

Use source-only copies for the installation test. Set `legacy_source`
to the original monitor directory. Set `roster_source` to the parent
directory of the roster monitor copy. Include `builder_roster.py` at
the root of that copy.

```sh
python3 -B qa/test_native_pool_monitor_install.py "$legacy_source" "$roster_source"
python3 -B -m unittest qa.test_native_pool_slot_capacity
```

The claim tests use a fixed clock and simulated signed responses. The
sentry classifier test exits before it starts the supervision loop.

## Qualify recovery after lease expiry and reassignment

For a runtime that already has the expiry patch, use the installed source
directories as read-only inputs. The fixtures copy the Python modules to
temporary directories. They do not copy slot data. Set `pool_dir` and
`observer_dir` to the runtime and hourly observer directories. Set
`test_cli` to the absolute path of the test CLI.

```sh
python3 -B qa/test_native_pool_retained_checkout.py --runtime "$pool_dir" --observer "$observer_dir"
python3 -B qa/test_native_pool_expired_reassignment.py "$pool_dir" --host native --cli "$test_cli"
python3 -B qa/test_native_pool_expired_reassignment.py "$pool_dir" --candidate --host native --cli "$test_cli"
python3 -B qa/test_native_pool_expired_reassignment.py "$pool_dir" --candidate --host workerd --cli "$test_cli"
```

The default expiry test uses the runtime copy of `expired_reassignment.py`.
The `--candidate` option selects only that module from this checkout.
Compare the source path and SHA-256 digest in each expiry report. A successful
candidate test does not verify the installed version. Keep the installed
files and retained slots unchanged during qualification.

For a legacy runtime with the signed detached-release receipt reader,
apply the expiry patch to a disposable copy. Install the hourly observer in
a temporary directory. The fixture checks fresh installation, repeat
installation, upgrade and rollback before it checks retained custody.

```sh
repo=$(git rev-parse --show-toplevel)
pool_fixture=$(mktemp -d)
observer_fixture=$(mktemp -d)
cp "$pool_dir"/{guardian,rollover,recovery-common,detached_release}.py "$pool_fixture/"
for module in builder_roster.py provider_capacity.py; do
  if test -f "$pool_dir/$module"; then cp "$pool_dir/$module" "$pool_fixture/"; fi
done
python3 -B deploy/hourly-build-check/install.py "$observer_fixture"
cp "$repo/integrations/native-pool/expired_reassignment.py" "$pool_fixture/"
git -C "$pool_fixture" apply "$repo/integrations/native-pool/expired-reassignment.patch"
python3 qa/test_native_pool_expired_reassignment.py "$pool_fixture" --host native --cli "$test_cli" --native "$test_native"
python3 qa/test_native_pool_expired_reassignment.py "$pool_fixture" --host workerd --cli "$test_cli"
python3 qa/test_native_pool_retained_checkout.py --runtime "$pool_fixture" --observer "$observer_fixture"
```

Set `pool_dir` to the installed pool runtime directory. Set
`test_cli` and `test_native` to absolute paths for disposable testing.
Build the Workerd bundle before the fixture if the build exceeds the local
fixture time limit. Use `--worker-config` with a local configuration for that
bundle.

The guardian records the signed lease deadline and the supervisor process
start time while the supervisor runs. A later signed status must show an
active lease for a different signer and generation after that deadline.
The old supervisor and its process group must have exited. The guardian
checks the prior binding, Git commit, and delivery queues before it starts
the normal claim wait.

The rollover checks the same reassignment and the exact successor binding.
An initial rollover requires a fresh claim from the normal claim wait. A
recorded rollover can resume for the same successor claim. The rollover saves
the predecessor commit under a generation-specific Git ref. It retains the
binding files, delivery records, and existing archives. A missing process
record, missing signed lease deadline, or uncertain read stops recovery.

A retained checkout can supply host evidence when the protected enrollment
matches the exact claim and the managed host uses a binding in the slot loop.
The observer checks the signed lease, scoped broker, process ancestry, and
the working directories of the broker and host. It reads command evidence
from the retained checkout. The guardian uses this observation to prevent a
second host for that claim. The retained-checkout fixture supplies process
and enrollment observations and runs a test in the retained checkout.

A start attempt without a launch record requires operator reconciliation.
Keep the checkpoint while you verify the broker process and the signed claim.
An uncertain retained-host read stops guardian dispatch for that enrollment.

## Test the observer sweep

Set `monitor_dir` to the private monitor directory with `monitor.patch`
applied. Run these commands from the repository root.

```sh
python3 -B qa/test_native_pool_observer_sweep.py --monitor-dir "$monitor_dir"
python3 -B qa/test_native_pool_observer_install.py --monitor-dir "$monitor_dir"
python3 -B qa/test_native_pool_slot_capacity.py
```

The tests copy only the monitor source files. The tests use simulated
signed reads and a test session wrapper. The install test starts detached
processes with private logs. It tests the sentry stop file, observer
`SIGTERM` during a read, restart, and rollback.

For an agent-turn 0.34.0 managed worker with no `supervisor.pid`, the
capacity observer checks the enrolled signer, project scope, and worker
process. It compares the process birth with the private credential
inventory. A single empty claim attempt gives local evidence that the
worker is waiting. A claim binding, a second attempt, a taint, an admission
record, or a reservation prevents a managed idle result.

This path covers a fresh generation before its first assignment. It uses
the private `identity.json` and matching `receipt.json` from shared worker
enrollment. A legacy identity file, guardian override or retained inventory
lease for that key makes the sample unknown. The guardian must support
the exact `--identity-file` selector and return raw text for `pubkey`
(as in `expired-reassignment.patch`). JSON-only guardians cannot confirm
this signer. The observer never falls back to the operator identity.

A poll overlapping the sample can also give an unknown result. Take a
new sample between polls. Keep the admission fence after a ticket until
the next managed generation starts.

The observer reads the ready queue with the enrolled signer. It compares
local evidence before and after the read. It reports only matching queue
candidates from a sample that finishes within 60 seconds. Changes to the
admission directory can invalidate a sample even if the worker removes
the admission record during the read.

A deployment without readable credential inventory, process scope, or
admission evidence gets an unknown result. The isolated tests use test
process data and simulated signed responses. To verify a historical
point in time, use signed canary evidence from that deployment.

The observer limits each signed status or comment read to five seconds.
It limits all status and comment reads in one sweep to 90 seconds.
The next sweep starts at the first tix that the limit deferred. If that
tix leaves the subtree, the next sweep starts at its sorted successor.

A failed status read gives an unknown status. A failed comment read
keeps the last valid cursor. An incomplete comment read prevents a
review wait alert for that tix. Look for `status_error`, `comments_error`,
and `comments_complete` in the health snapshot. The observer reports
`signed_ticket_reads_degraded` when a read is incomplete. The sentry can
start an investigation for `signed_status_read_outage` or
`signed_comments_read_outage`. The observer records failures separately
for each tix and each read operation. It confirms an outage when two
failed attempts for that operation occur at least 180 seconds apart
in the same degradation period. Two successive successful attempts
end the period and clear the outage. A failed attempt resets the
count of successful attempts. A skipped read leaves the count
unchanged. Removal of the tix from the sweep clears the outage.
A valid comment page counts as a successful read even when more pages
are available. The sentry starts
one investigation per outage while it runs. The general
`signed_ticket_reads_degraded` alert stays in the health snapshot for
diagnosis.

The sentry uses snapshots that are at most 180 seconds old. This limit
also applies to tix lease and review alerts. For a queue alert, the
sentry needs two distinct open status samples. The sentry checks these
samples at least 60 seconds apart. Each check needs a current signed
ready result and verified idle capacity. Missing eligibility or capacity
clears the pending alert. A tix that the sweep limit deferred can keep
its pending alert while the signed checks pass. It cannot cause an
incident until another open status sample is available. If a new
snapshot arrives during the check,
the sentry checks the replacement once before its next wait. When
slot capacity is unknown, the sentry can use a signed claim in a current
snapshot. The ticket, signer, and generation must match the local binding.
The signed task path must have the correct form. If the binding has a task
path, the paths must match. The signed lease must be current at the time
of the sentry check. An older snapshot without the signed claim identity
cannot confirm a slot claim. Restart the observer and sentry together.

## Install or restore the observer sweep

Use Bash on the monitor host. Run the commands from the repository root
as the account that operates the native build pool. The observer and
sentry are detached processes. The observer runs in a signed Tixology
session. The sentry uses a stop file.

### Identify the processes

Read the PID files. Check the user, start time, command, and parent PID
for each process. Make sure the session is the parent of the observer.
Make sure the observer is the parent of the watch process. Make sure
there is one sentry and one observer. Stop the procedure if the process
list does not agree with the PID files.

```sh
monitor_dir="$HOME/.local/state/tixology/native-pool/monitor"
tix_bin="$HOME/.local/bin/tix"
umask 077
session_pid=$(cat "$monitor_dir/session.pid")
observer_pid=$(cat "$monitor_dir/observer.pid")
watch_pid=$(cat "$monitor_dir/watch.pid")
sentry_pid=$(cat "$monitor_dir/sentry.pid")
/bin/ps -p "$session_pid,$observer_pid,$watch_pid,$sentry_pid" \
  -o user,pid,ppid,lstart,command
/bin/ps -axo user,pid,ppid,command |
  awk -v dir="$monitor_dir" 'index($0, dir "/observe.py") || index($0, dir "/sentry.py")'
```

Use the absolute Python interpreter, origin, and project from the process
listing. Read the two log paths from the live file descriptors before
stopping either process. The commands below assume each process appends
stdout and stderr to the same regular file. Check those descriptors and
keep their existing destinations.

```sh
/usr/sbin/lsof -a -p "$session_pid,$sentry_pid" -d 1,2
session_log=$(/usr/sbin/lsof -a -p "$session_pid" -d 1 -Fn | sed -n 's/^n//p')
sentry_log=$(/usr/sbin/lsof -a -p "$sentry_pid" -d 1 -Fn | sed -n 's/^n//p')
[[ -f "$session_log" && -f "$sentry_log" ]] || exit 1
```

Set `python_bin`, `origin`, and `project` to the verified values before
continuing. Define these bounded checks in the same shell.

```sh
wait_until() (
  limit=$1
  shift
  SECONDS=0
  until "$@"; do
    if (( SECONDS >= limit )); then
      return 1
    fi
    sleep 1
  done
)

gone() {
  local pid
  for pid in "$@"; do
    if kill -0 "$pid" 2>/dev/null; then return 1; fi
  done
  return 0
}
```

### Stop and install

Create the stop file. Wait for the sentry to exit before you stop the
observer. If an investigation is active, let it finish before you start
a new sentry. Check `investigations.ndjson` and the recorded process PID.

```sh
touch "$monitor_dir/stop"
wait_until 180 gone "$sentry_pid"
```

Check the observer and watch process identities again before you send
the signal. The observer can finish its current sweep before it exits.
Wait for the observer, its session wrapper, and its watch child to exit.

```sh
kill -TERM "$observer_pid"
wait_until 240 gone "$session_pid" "$observer_pid" "$watch_pid"
```

Stop at any failed check or timeout. Inspect the same PIDs and the logs
before you continue. Keep `monitor.lock` and `sentry.lock` in place.

For a monitor with `monitor.patch` applied, run the install command below.
For an upgrade, add `--previous-patch "$previous_patch"` before
`"$monitor_dir"`. Set `previous_patch` to the exact sweep patch used in
the previous install. Save the backup path that the installer prints.

```sh
integrations/native-pool/install_observer_sweep.py install "$monitor_dir"
```

### Start the observer and sentry

Record the current snapshot file identity. Start one observer in the
signed session. Append to the existing session log.

```sh
prior_snapshot=$(stat -f '%i:%m' "$monitor_dir/latest.json")
(
  cd "$monitor_dir" || exit 1
  nohup "$tix_bin" --origin "$origin" --project "$project" --identity-file "$monitor_dir/identity.json" \
    session run --no-prompt -- "$python_bin" -B "$monitor_dir/observe.py" \
    </dev/null >>"$session_log" 2>&1 &
  echo "$!" >session.pid
)
new_health() {
  local snapshot
  snapshot=$(stat -f '%i:%m' "$monitor_dir/latest.json") || return 1
  [[ "$snapshot" != "$prior_snapshot" ]] &&
    jq -e 'any(.tix[]; .status != null and .status != "unknown")' \
    "$monitor_dir/latest.json" >/dev/null
}
wait_until 240 new_health
```

Check the new `session.pid`, `observer.pid`, and `watch.pid` with
`/bin/ps`. Check the commands and the parent PIDs. A new observer starts
its comment cursors at zero and reads the signed pages again.

Remove the stop file before you start the sentry. Record the log line
count before the start. Start one sentry. Wait for a new supervision
record without a read error.

```sh
prior_lines=$(wc -l <"$monitor_dir/supervision.ndjson")
(
  cd "$monitor_dir" || exit 1
  rm -- stop || exit 1
  nohup "$python_bin" -B "$monitor_dir/sentry.py" \
    </dev/null >>"$sentry_log" 2>&1 &
)
new_supervision() {
  [[ $(wc -l <"$monitor_dir/supervision.ndjson") -gt $prior_lines ]] &&
    tail -n 1 "$monitor_dir/supervision.ndjson" |
    jq -e 'has("alerts") and (has("error") | not)' >/dev/null
}
wait_until 180 new_supervision
/bin/ps -p "$(cat "$monitor_dir/sentry.pid")" -o user,pid,ppid,lstart,command
```

### Roll back

If startup or verification fails, identify the replacement processes
that are still active. Stop those processes with the same stop file and
signal procedure. Confirm that no sentry, session, observer, or watch
process is active. Leave the lock files in place. Set `backup` to the
path saved during the install. Restore the source files.

```sh
integrations/native-pool/install_observer_sweep.py rollback --backup "$backup" "$monitor_dir"
```

The installer compares the current source files with the source receipt
in the backup. If the installer reports a difference, leave the source
files in place. Identify the later change with operations. Use the later
change's verified rollback procedure first, or ask operations for a
compatible restore. This applies to a later observer role update from
PR 149. Run the rollback command again only after the current sources
match the receipt. If the backup has no receipt, ask operations to verify
a restore. Keep the source receipt and the backup together.

Repeat the start and verification procedure with the restored files.

The installer matches the observer and sentry source together against the legacy
three-slot layout and the registered roster layout. A registered pool must
have its original regular `builder_roster.py` in the monitor's parent directory.
For an upgrade, pass the exact previously installed patch to `--previous-patch`.
Verify both installations on disposable copies of their source directories.

```sh
python3 qa/test_native_pool_observer_layout.py "$legacy_monitor" "$registered_monitor"
python3 qa/test_native_pool_observer_sweep.py --monitor-dir "$legacy_monitor" --registered-monitor-dir "$registered_monitor"
```

## Start a claim wait after a detached successor

Use this recovery when the original lease has expired and the successor has
submitted the same tix for detached review. Keep the original slot and its
activity state. The immutable receipt must be readable with the successor
signer. The current signed status must show the same task path and
`awaiting_review`.

Prepare a separate numbered slot outside the guardian's current builder roster.
For a three-builder roster, use slot 4 or higher.
For a five-builder roster, use slot 6 or higher.
Use a clean checkout of the same Git repository. Use the original slot signer. Give the slot its own
credential keeper and a private `activity-state` directory. Do not copy an
activity outbox into this directory. The normal launcher starts the claim wait
with this state directory.

Stop the guardian before you install or run the recovery command. Use an
approved runtime directory. Install the recovery command from this checkout.

```sh
python3 -B deploy/native-pool/install-detached-reassignment.py "$pool_dir"
python3 -B "$pool_dir/detached_reassignment.py" --help
```

Use full values from the signed status, immutable receipt, and retained
records. Supply the activity tix that owns the stale record. This can differ
from the expired tix. Use the SHA-256 of the UTF-8 representation of the
one-row SQLite result list, including its sequence, run, kind, body, time,
delivery state, and reason. Keep the row body private. Run the command with
`--check` to verify the evidence. Run the same command without `--check` to
start the claim wait.

Restart the guardian after the command exits. The reservation prevents the
guardian from starting the original slot. If launch fails after reservation,
check the new process and signed claim before any further attempt. Keep both
reservations and the original evidence during that check.

Run the installer with `--rollback` to remove the recovery code before
activation. Rollback requires a stopped guardian and no launch reservations.

To update an installed copy, keep the guardian stopped and resolve all launch
reservations. Use the installer to roll back the previous installation. Run
the installer from the reviewed checkout to install the update. Compare the
installed `expired_reassignment.py` with the file in this directory before
you restart the guardian. If the installer reports different source bytes,
stop the update and inspect the installed files and the rollback snapshot.

Run the fixture below with a disposable server and CLI. Repeat it with
`DETACHED_RECOVERY_TEST_HOST=workerd` for the local Worker. Set
`DETACHED_RECOVERY_TEST_WORKER_CONFIG` if you use a prebuilt Worker bundle.

```sh
DETACHED_RECOVERY_TEST_HOST=native \
DETACHED_RECOVERY_TEST_CLI="$test_cli" \
DETACHED_RECOVERY_TEST_NATIVE="$test_native" \
python3 -B -m unittest qa.test_native_pool_detached_reassignment
```

## Native pool rollover receipts

The native pool operator runtime is outside this repository. The receipt
patch applies to the runtime with the lease expiry and reassignment patch
installed. Install these patches after independent review and operator
approval for the slot.

The runtime can read an immutable release receipt with the operation ID.
An older slot record can omit that ID. The runtime uses the signed tix,
claim, and generation to find the receipt, then reads it again by operation
ID. The signer must have task read and claim authority. For a review
submission, the receipt must identify the checkout commit. For a hold,
the receipt must contain the checkpoint for that commit.

The launcher records the operation ID, revision, and checkout commit in
`active.json` before it changes the checkout. After rollover, the
`prior_release` entry in `rollovers.ndjson` contains the same fields.
A generation-specific Git ref preserves the released checkout.

If the same signer claims the same tix again, the launcher verifies the
current claim before it reuses the checkout. An exact release receipt can
identify the candidate commit. The launcher keeps this commit and records
the previous release under `prior_release` in `active.json`.

If there is no release receipt, the launcher requires one applicable
retained binding for the previous claim. It checks that the task journals
contain no pending entries. The checkout commit must match the commit
in the active record or in the stale restart record. A stale restart
record must also match the previous binding and the worktree. These checks
also apply when an older active record has missing claim fields.
An expired reassignment checkpoint keeps its existing recovery checks.
The launcher stops a same-tix reclaim if that checkpoint applies.
For idle recovery, the guardian checks signed completion first.
If the tix is complete, an expired reassignment checkpoint does not stop idle
recovery. If the tix is open, the checkpoint stops detached receipt recovery.
The guardian also stops detached receipt recovery while the previous generation
is still claimed.
The launcher stops if it cannot verify the checkout. It stops if the
worktree has changes or if a Git operation is in progress.

## Recover a release from an isolated checkout

Install `rollover-isolated-release.patch` after the regulated receipt
patch. For the generic runtime, also install the generic receipt patch.
Check the isolated release patch on a private copy of the source files.
Use the procedure below to stop the processes that use the runtime
before you replace these files. Keep the original runtime files for
rollback. Keep all existing slot records and checkpoint bundles.

A worker can submit a review artifact from an isolated checkout. If the
managed checkout is clean at its recorded initial commit, rollover can
verify the exact signed artifact from the registered private archive.
The launcher verifies the archive SHA-256 and Git commit in a temporary
repository. It verifies the live successor claim and the delivery queues
before it changes the managed checkout. A same-tix reclaim also requires
signed review feedback for that artifact.

## Check the patches

Put copies of the operator files in a private staging directory. Use
`TIXOLOGY_POOL_TEST_RUNTIME` to identify that directory. Copy
`detached_release.py`, `guardian.py`, `recovery-common.py`, and
`rollover.py` from the regulated operator root. For a runtime with the
lease expiry and reassignment patch, also copy `expired_reassignment.py`.
Copy `guardian_013.py` and `runtime_013.py` from the reviewed generic
runtime staging directory. The fixture applies the lease expiry and
reassignment patch when the source files come from the legacy runtime.
Run this command from the repository root.

```sh
TIXOLOGY_POOL_TEST_RUNTIME="$staging" python3 -B qa/test_native_pool_rollover.py
```

Run the receipt tests with the verified legacy files. Repeat the tests
with the verified installed lease expiry and reassignment files. The fixture
uses temporary Git checkouts and a CLI fixture. The signed service tests use the
`detached_claim_review` suite.

Use `qa/detached_release_upgrade.py` to check a service upgrade with the
actual CLI and signer. Select `native` for SQLite or `workerd` for the
local Worker. Supply the old and new native binaries or Wrangler
configuration files as the two arguments after the host. Set
`--previous-schema` to the original schema version (`47`, `50`, or `51`). Supply the fixture signer with
`--signer` and the CLI with `--cli`. Use `--pool` to select the copied
operator files.

## Install and roll back

Make a backup of the project database before the service upgrade.
Start the service with schema 52 before you install the operator
patches. The service adds an index to the existing receipt table when
it opens the project. Read an earlier release by claim. Compare it
with the receipt read by operation ID.

Stop the operator processes that use the files before you replace them.
Keep private copies of the reviewed runtime files. For a legacy runtime,
install the lease expiry and reassignment patch first. Include its
`expired_reassignment.py` module. Check the receipt patch against a copy
of the installed files. Apply it to the regulated operator root only
after the check and tests pass.

```sh
git -C "$pool" apply --check "$repo/integrations/native-pool/rollover-receipt.patch"
git -C "$pool" apply "$repo/integrations/native-pool/rollover-receipt.patch"
```

If the forward check fails, check `git apply --reverse --check` with the
same files and patch. A successful reverse check identifies an installed
patch. If both checks fail, stop and inspect the runtime files.

For the generic runtime, first install the regulated receipt patch.
Then check and apply
`rollover-receipt-generic.patch` in the directory that contains
`guardian_013.py`. Use the patched `detached_release.py` with both
runtimes. If you apply the generic patch first, the generic guardian
can still verify completed predecessors. It stops a detached restart
until the regulated receipt helper is available.

Use the signed receipt lookup on a service with the claim lookup route
before you restart a slot with a replaced predecessor receipt. A rollback
of the CLI or plugin can use the patched operator runtime. If the operator
runtime must also roll back, verify that the slot has a recorded operation
ID and that a signed direct read returns that exact release before you
resume it. Stop the slot if verification fails. Restore the runtime files
from immediately before the receipt patch to keep reassignment recovery.
Keep the slot state and the Git refs.

An older service rejects a project with schema 52. Keep the service
that supports schema 52 during a CLI or operator rollback. To restore
an older service, use its compatible project backup.

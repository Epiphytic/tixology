# Local listener service

`tix-agentd` runs one asynchronous task per listener in one process.
A listener accepts a local notification and acknowledges it. It never
starts a coding process or interprets a shell command. These listeners
are separate from remote subscriptions and the [operation journal](journal.md).

Use one service for each execution account. For different trust boundaries,
use separate accounts or virtual machines. Tasks inside one service share
the same OS identity and address space. Their mailboxes isolate messages,
not privileges.

## Install under the execution account

Build from the reviewed checkout. The daemon is a separate executable.
The regular Tix CLI installer does not install it. Choose a stable location
owned by the execution account and protected against writes by other users.
Use a short absolute state path that will fit a Unix socket address.

For a new installation with no existing configuration, run the following.

```sh
cargo build --locked --release --manifest-path crates/agentd/Cargo.toml
bin="$HOME/.local/bin/tix-agentd"
root="$HOME/.local/state/tix-agentd"
(
  set -eu
  umask 077
  mkdir -p "$(dirname "$bin")" "$(dirname "$root")"
  test ! -e "$bin" && test ! -L "$bin" || exit 1
  mkdir -m 700 "$root"
  install -m 700 crates/agentd/target/release/tix-agentd "$bin"
  printf '%s\n' '{"agents":[{"id":"builder"},{"id":"reviewer"}]}' > "$root/config.json"
  "$bin" --root "$root" install
  "$bin" --root "$root" enable
  "$bin" --root "$root" start
)
```

On macOS, installation stores an inactive template. Enabling publishes
the LaunchAgent for GUI login. On Linux, enabling links the user unit
to the default target. A user manager must be running. The daemon does
not change login or lingering policy. A machine restart brings the service
back when that account's manager starts.

## Observe and reload

```sh
"$bin" --root "$root" service-status
"$bin" --root "$root" status
"$bin" --root "$root" notify builder
"$bin" --root "$root" reload
```

Use `service-status` for the manager and `status` for the running PID,
revision and listener counters. Edit `config.json` before reloading it.
The file must be private and no larger than 64 KiB. Use up to 500 unique
IDs of 1 to 64 ASCII letters, digits, dots, hyphens or underscores.

On initial startup the daemon validates and saves the configuration.
Each valid reload replaces the accepted state in `desired.json` and
advances the revision. Invalid updates leave the previous listeners in
place. Restart restores the last accepted state. Notification counts are
local to a running task and disappear on restart. Keep the directory
private and preserve a corrupt snapshot for investigation.

For a managed service use `service-stop` to stop it now or `disable`
to stop it and turn off persistence. The `stop` request is for a foreground
`run` process. A service manager may restart a process stopped that way.

```sh
"$bin" --root "$root" disable
"$bin" --root "$root" uninstall
```

Uninstall before moving the binary or changing its path. The executable
and the state directory remain available for recovery.

## Qualify a disposable service

```sh
cargo test --locked --manifest-path crates/agentd/Cargo.toml
uv run --script qa/agentd_profile.py crates/agentd/target/release/tix-agentd
```

The profile exits the launching shell, checks notification delivery,
rejects a duplicate ID, reloads the listener set and forces process death.
It then checks the restored listener set with invalid input still on disk.
It samples child processes every 250 ms for 60 seconds at each size.

On ARM64 macOS and an ARM64 Ubuntu 24.04 guest, one run per size gave
these wall times in milliseconds and resident memory in bytes. Each
sample held 11 descriptors. Idle CPU was below measurement resolution.

| Host | Listeners | Startup | Reload | Restore | RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS | 1 | 48.56 | 21.04 | 19.05 | 2555904 |
| macOS | 100 | 42.27 | 32.24 | 23.02 | 2686976 |
| macOS | 500 | 77.94 | 23.26 | 22.08 | 3407872 |
| Ubuntu | 1 | 23.38 | 14.63 | 3.42 | 2863104 |
| Ubuntu | 100 | 25.86 | 6.28 | 3.82 | 3002368 |
| Ubuntu | 500 | 25.69 | 5.08 | 3.14 | 3579904 |

## Track a signed lifecycle

Lifecycle tracking is optional. Keep the service stopped for initialization.
Install a private mode 0600 `lifecycle-policy.json` under the state root.
Provide the trusted operator public key, the operator-signed host enrollment,
`cadence_ms`, `ttl_ms` and `max_recovery_attempts`. The cadence must be
positive and shorter than the TTL. Use at most 60,000 ms for the TTL and
one to eight recovery attempts. Use distinct operator and host keys.
Keep both private keys outside the service. Protect the root against
replacement or rollback, including when restoring a backup.

```sh
"$bin" --root "$root" lifecycle-init
"$bin" --root "$root" start
"$bin" --root "$root" lifecycle-status builder
"$bin" --root "$root" lifecycle-control < signed-registration.json
"$bin" --root "$root" lifecycle-report < signed-report.json
```

Use a configured listener ID. Initialization creates a ledger once.
The policy and ledger must match on every restart. Changing the policy
requires a planned migration. Keep active IDs in the listener config.
Remove retired listeners from the configuration when no longer needed.
The ledger retains up to 1,024 retired records separately from 500 active
agents. IDs remain reserved. Preserve the ledger when a limit is reached.
A backward clock adjustment can delay restart until time catches up.
Each start persists a new supervisor epoch before accepting requests.
Get the current epoch and control sequence from status before signing.

The operator signs controls with `sign_agent_control`. Start registration
at generation one. Use the next global control sequence and include the
desired revision and any assignment with lease evidence. The operator
can hold, release, drain, request recovery or retire an agent. Recovery
advances the generation. Exceeding the configured recovery budget holds
the agent. The ledger records decisions and never launches a process.

An external host reporter calls `sign_agent_report` on its configured
cadence. Include the epoch, generation, increasing per-agent sequence,
observation, runtime versions, progress, acknowledged revision and an
issue and expiry time in Unix milliseconds. Compare the acknowledged
revision to the desired revision to identify pending changes. Check
progress separately from liveness. Status becomes late after a missed
cadence and uncertain at expiry. Neither changes the operator's assignment.
Lease status reflects the supplied evidence. Consult Tix for live authority.

Reports stay in memory. Restart discards observations while preserving
controls and recovery counts. A fresh signed report must use the new epoch.
The [fixture signer](../../crates/agent-host/examples/lifecycle_fixture.rs)
uses public test keys. Use it only in disposable local tests.

```sh
cargo build --release --locked --manifest-path crates/agentd/Cargo.toml
cargo build --release --locked --manifest-path crates/agent-host/Cargo.toml --example lifecycle_fixture
uv run --script qa/lifecycle_profile.py crates/agentd/target/release/tix-agentd \
  crates/agent-host/target/release/examples/lifecycle_fixture
```

One ARM64 macOS run measured the following. Sending includes a separate
fixture signer and CLI process per report. The daemon used no measurable
CPU during the 5.1-second idle interval. Ledger contents and modification
time stayed unchanged during reports and expiry.

| Agents | Send all (ms) | Daemon CPU (ms) | RSS (bytes) | Restart (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 8.68 | 0.16 | 3211264 | 52.46 |
| 100 | 762.35 | 14.16 | 3817472 | 49.10 |
| 500 | 4068.49 | 68.81 | 5373952 | 58.34 |

At 500 agents the sequential fixture exceeds its one-second cadence.
Allow enough time for a full reporting cycle and scheduling delays when
choosing a cadence for a host.

## Recover a listener offline

Build and install the independent recovery program beside the daemon in
the protected executable directory. Use the same account and state root
as the installed service. The commands below need neither a Tix session
nor a working plugin or network connection.

```sh
cargo build --locked --release --manifest-path crates/agentd/Cargo.toml --bins
rescue="$(dirname "$bin")/tix-agent-recover"
test ! -e "$rescue" && test ! -L "$rescue" &&
  install -m 700 crates/agentd/target/release/tix-agent-recover "$rescue"
"$rescue" --root "$root" doctor
"$rescue" --root "$root" pause
"$rescue" --root "$root" restart
"$rescue" --root "$root" inspect
"$rescue" --root "$root" resume
```

Pause persists across a crash. The paused daemon can report status while
refusing writes. A cold paused start leaves the accepted configuration and
lifecycle epoch untouched. Inspect any ownership conflict before proceeding.
Never clear locks or signal a PID copied from an old diagnostic.

To inspect interrupted operations, pause and stop the managed service.
Supply an absolute journal path and the trusted instance, minimum generation
and minimum watermark from independent records.

```sh
"$rescue" --root "$root" stop
"$rescue" --root "$root" reconcile --journal "$journal" \
  --instance "$instance" --generation "$generation" --watermark "$watermark"
```

Inspection returns aggregate counts. It preserves the database and WAL.
SQLite can maintain the shared memory index. The inspector bounds each
database, WAL and shared memory file at 128 MiB. Preserve the directory
when validation fails. Use the [journal recovery procedure](journal.md)
to reconcile uncertain effects with their external systems. The companion
never acknowledges deliveries, releases claims or retries effects.

### Replace the stopped executable

Obtain the candidate and expected SHA-256 digest from a trusted release
process. Verify provenance independently before launching any candidate.
A matching checksum cannot establish who published the file. Use an
absolute path. Keep the service paused throughout the operation.

```sh
"$rescue" --root "$root" upgrade --candidate "$candidate" --sha256 "$expected"
"$rescue" --root "$root" start
"$rescue" --root "$root" verify
"$rescue" --root "$root" start
"$rescue" --root "$root" resume
```

Verification checks the paused candidate's ability to read the accepted
state and stops it before recording success. If interrupted, inspect the
stopped installation with `reconcile` and follow its suggested next step.
To restore the previous executable, pause and stop the service, run
`rollback`, then `start` and `resume`. Rollback checks the retained bytes
and recovery format. It never executes the failed candidate.

### Recover an unreadable or older executable

Use the independently installed companion if the original executable
cannot report its recovery format. Stop the original service first and
confirm the owning account, executable location and state root. Pause
the root and inspect it. The explicit rescue option skips execution of
the old program and disables rollback to it.

```sh
"$rescue" --root "$root" upgrade --no-rollback --candidate "$candidate" --sha256 "$expected"
```

Verify or roll back a pending normal upgrade before attempting a different
`--no-rollback` rescue. Keep the backup intact.

The companion keeps the old bytes for inspection. Use the same flag
when resuming an interrupted rescue. Verify the paused candidate before
resuming work. A failed candidate can require another independently
verified rescue build. Refuse unexpected changes to recorded files and
retain the recovery directory for investigation.

### Reproduce the offline checks

```sh
cargo build --locked --manifest-path crates/agentd/Cargo.toml --bins
cargo build --locked --release --manifest-path crates/agentd/Cargo.toml --bins
uv run --script qa/agentd_recovery.py crates/agentd/target/release \
  crates/agentd/target/debug/tix-agentd
cargo test --locked --release --manifest-path crates/agent-upgrade/Cargo.toml \
  profile_32_mib_upgrade_and_rollback -- --ignored --nocapture
```

The fixture copies both programs to a private directory and checks an
unmanaged listener with no working plugin or server. On Apple M5 Max,
five runs of the 32 MiB swap profile with a simulated format probe took
a median 1.047 seconds to install and 499 ms to roll back. A disposable
Ubuntu ARM64 systemd user service also completed a paused upgrade between
distinct binaries, verified the candidate and restored the original digest.

See the [static host qualification](milestone-02.md) for restart tests.

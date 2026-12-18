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

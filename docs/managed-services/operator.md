# Manage a Tix listener and reconnect to work

Use `tix agent --help` for operations and `tix agent OP --help` for their inputs.
The [manage-agents skill](../../integrations/agent-turn/skills/manage-agents/SKILL.md)
maps conversational requests to the same commands. Start with a preview.

```sh
root="$HOME/.local/state/tix-agentd"
tix agent --dry-run start --root "$root"
```

The preview selects a helper and arguments without starting it or reading signed
input. On execution, read both the exit status and the JSON response. Check
`schema` for `tix.agent.v1`, then `outcome` and `result`. A planned command has
no result. A successful query can return a failed job or a disconnected host.
Check the nested state before deciding what to do next.

## Install a new local listener

The standard CLI download omits the optional service binaries. Build a matching
set from the same reviewed revision. This example creates a new private
installation under your account. Use absolute paths with ancestors protected
against writes by other users. The CLI locates helpers beside the resolved
executable. Keep this directory stable for as long as the service is installed.

```sh
bin="$HOME/.local/lib/tix-agents"
root="$HOME/.local/state/tix-agentd"
(
  set -eu
  umask 077
  mkdir -p "$(dirname "$bin")" "$(dirname "$root")"
  mkdir "$bin" "$root"
  for crate in cli agentd agent-command-cli agent-status-cli agent-router-cli
  do
    cargo build --locked --release --manifest-path "crates/$crate/Cargo.toml" --bins
  done
  install -m 700 crates/cli/target/release/tixology "$bin/tix"
  for tool in agentd/tix-agentd agentd/tix-agent-recover agent-command-cli/tix-agent-command \
              agent-status-cli/tix-agent-status agent-router-cli/tix-agent-router
  do
    install -m 700 "crates/${tool%/*}/target/release/${tool#*/}" "$bin/"
  done
  printf '%s\n' '{"agents":[{"id":"builder"}]}' > "$root/config.json"
  "$bin/tix" agent install --root "$root"
  "$bin/tix" agent persist --root "$root"
  "$bin/tix" agent start --root "$root"
  tries=0
  until "$bin/tix" agent list --root "$root"
  do
    tries=$((tries + 1))
    if [ "$tries" -ge 10 ]; then exit 1; fi
    sleep 1
  done
)
```

Use the [service guide](agentd.md) for login manager requirements, lifecycle
policy and initialization. Persist enables startup through the user manager.
Local listeners receive notifications. They do not launch a model. The
following examples use the same installation.

```sh
export PATH="$bin:$PATH"
tix agent effective-config --root "$root"
tix agent inspect --root "$root"
```

Stage the intended listener IDs in private mode 0600 `config.json`. Use
`configure --root "$root"` to reload, or `scale --root "$root"` when changing
the count. Both apply the complete file. Compare the accepted revision and
IDs from `effective-config` with live `list` output. Check assignments before
removing a listener. Scaling changes local listeners only.

## Check local warm capacity

On a supervisor with placement enabled, use the private installation above.
Point it at the existing provider ledger and its matching mode 0600 provider
policy. Both paths must be absolute. The listener configuration and remote
status reader policy serve different purposes.

```sh
"$bin/tix" agent placement-status \
  --ledger "$ledger" --provider-policy "$provider_policy" | jq .result
```

This local query leaves assignments and capacity unchanged. Check
`last.reason`, `last.queue_delay_ms` and `last.cache_hit` together. Before the
first observation, `last` is null. The cumulative `cache_hits` counts reported
hits. A free slot can still fail the next ticket's resource, isolation or
compatibility checks. Use `below_min` to spot a warm capacity shortfall and
`cleanup_pending` and `draining` to investigate stalled turnover. Verify the
exact generation and cleanup evidence before retiring capacity.

A failed preflight leaves the queue head in place. Supply compatible capacity
or resolve that ticket through the normal queue controls. If a concurrent
reservation takes the slot after pickup, the supervisor holds the claim for
reconciliation. Check custody before retrying. Run reconciliation regularly
so idle time and drain decisions reflect completed cleanup.

Enabling placement is a one-way change for that ledger. Setting both warm
limits to zero stops admission and allows draining. The ledger stays versioned
even after every assignment finishes and every disposal is verified. Keep
the ledger and its matching supervisor together for recovery. If an older
supervisor is required, finish and verify the drain first, then enroll fresh
capacity under a separate ledger and identity. Never remove placement state
or restore an older snapshot over live assignments.

## Control an enrolled host

Obtain separate signed controls from the lifecycle operator. Bind each to the
current host, agent, epoch, generation, sequence and expiration. Keep each
control in a separate private mode 0600 file. Use the appropriate command
for the intended transition.

```sh
tix agent enroll --root "$root" --signed "$register"
tix agent sleep --root "$root" --signed "$hold"
tix agent drain --root "$root" --signed "$drain"
```

For maintenance, check outstanding work, pause through `tix-agent-recover`
and follow [offline recovery](agentd.md#recover-a-listener-offline).
`restart --mode fresh` restarts the paused daemon with retained state.
`restart --mode resume` lifts the pause after verification. Both take
`--root "$root"`. Use [assignment recovery](recovery.md) for a replacement
model session. A listener restart cannot restore a transcript.

Use `tix agent stop --root "$root"` for a normal stop before any recovery pause.
For an upgrade, pause first, then stop the paused service with
`tix-agent-recover --root "$root" stop`.
Verify the candidate's provenance and digest independently before running
`tix agent upgrade --root "$root" --candidate "$candidate" --sha256 "$digest"`.
Inspect interrupted upgrades with `tix agent reconcile-recovery --root "$root"`.
Keep the backup and pause until the companion confirms the next safe action.

## Reconnect from an authorized client

Use private policies for [host observations](status.md),
[task commands](commands.md) and [event replay](routing.md). Each names a
trusted Tix executable and its own signing profile. Use the matching signing
session for each operation. The operator and supervisor need their own grants.
Passing global identity or project overrides to the bridge is refused.

```sh
tix agent list-shared --policy "$reader"
tix agent reconcile --state "$inbox" --context "$context"
tix-agent-router --state "$inbox" pending
tix agent result --policy "$issuer" "$operation"
```

Initialize the inbox using the routing guide before the first poll. On return,
reuse its protected state. Poll until caught up, inspect each reference, and
read the current record before acknowledging it. A new machine needs an
authorized stream and a valid starting point. A gap or a held cursor requires
reconciliation. The event stream covers published references only. Retain
operation IDs separately for exact result lookups.

To submit new work, choose a unique operation ID, record the payload digest
and use a deadline in Unix milliseconds within the grant's lifetime.

```sh
tix agent send --policy "$issuer" "$operation" --payload-file "$payload" --expires-at "$deadline"
tix agent follow --policy "$issuer" "$operation"
```

A timeout or unconfirmed reply can conceal a committed command. Query
`result` with the original ID, compare the digest and version, and leave an
unknown outcome on hold. Check the live grant, task generation, audience and
signing profile on denial. A host still needs a separately signed lifecycle
control before it can apply a restart.

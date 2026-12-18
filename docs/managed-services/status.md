# Observe a host through Tix

Use a dedicated observation task for a host or group of hosts that can
share the same visibility. Tix authenticates the signed requests from the
reporter and reader. The client trusts Tix to attribute the report. It
does not receive an independently verifiable signature from each agent.
No model starts when you request or publish a report.

## Select a reporter and reader

Use two distinct public keys with read permission on the observation
task. As the project operator, authorize the pair with a host ID and an
expiration in Unix milliseconds. Choose the same host ID as the local
lifecycle enrollment. Each ID can be registered once per project.

```sh
route="/tasks/$task/managed-status"
jq -n --arg host "$host" --arg reporter "$reporter" --arg reader "$reader" \
  --argjson expires_at "$deadline" \
  '{host:$host,reporter:$reporter,reader:$reader,expires_at:$expires_at}' |
  tix request POST "$route/grants" --json -
```

The grant covers the host's listener IDs and their limited diagnostics.
Use separate daemons if listeners need different readers. To revoke
access use `printf '{}\n' | tix request POST "$route/grants/$host/revoke" --json -`.
Revocation also hides earlier snapshots.

Build the client from the reviewed checkout.

```sh
cargo build --locked --release --manifest-path crates/agent-status-cli/Cargo.toml
status_cli="$PWD/crates/agent-status-cli/target/release/tix-agent-status"
```

Set up a private mode 0600 policy on each side. Use absolute paths,
a trusted Tix executable and a signing profile for the indicated actor.
Replace the example keys with lowercase 64-digit hexadecimal values.

```json
{
  "origin": "https://tix.example.org",
  "project": "demo",
  "task": "observe",
  "tix": "/home/user/.local/bin/tix",
  "profile": "observer",
  "host": "host",
  "reporter": "HOST_PUBLIC_KEY",
  "reader": "CONTROLLER_PUBLIC_KEY",
  "actor": "reader"
}
```

On the reporting machine change the actor to `reporter`, select the
reporter's profile and add two absolute paths. Set `daemon` to the
trusted `tix-agentd` executable and `root` to the running service's
private state directory.

## Request an observation

Keep the reporter clock synchronized with Tix. A report timestamped
before its refresh request is rejected with HTTP 409. If the clock
lags, synchronize it and run the report again while the nonce is live.

On the reporting machine run the following periodically, for example
every two seconds, during the observation window.

```sh
"$status_cli" --policy "$reporter_policy" report
```

Each invocation checks for pending requests. Without one it returns
`{"reported":false}` and skips local probes. A single snapshot can
answer up to eight simultaneous requests. From the reader account run
the following.

```sh
"$status_cli" --policy "$reader_policy" list
"$status_cli" --policy "$reader_policy" get
nonce=$("$status_cli" --policy "$reader_policy" refresh | jq -r .nonce)
"$status_cli" --policy "$reader_policy" follow "$nonce"
```

Use `refresh --follow` to wait in one invocation. Exit 3 means the
polling budget ended. Resume with the same nonce while it is live.
Exit 4 means a write may have succeeded. Follow the diagnostic before
submitting another request.

| Status | Meaning |
|---|---|
| current | A recent response answered this specific refresh nonce. |
| cached | A recent observation is available without a matching live response. |
| unknown | The grant exists but the host has never reported. |
| disconnected | Tix has received no new snapshot within 15 seconds. The last report may still be useful. |

A missing or inaccessible host returns 404. The reader client filters
the list to the pinned host and identities. Disconnected indicates
report age. It cannot establish that the daemon stopped. Request a
refresh to check a quiet host.

Snapshots include daemon version, pause state, observation time and
up to 32 listener rows in ID order. Check `truncated` for additional
listeners. Fresh lifecycle observations can show progress, report time
and runtime version. Progress is a counter at report time. Unknown
values remain null. The pending count covers active commands on this
task with the reporter as current lease owner and the host as audience.
It reveals no payload, result or lease token.

A project accepts at most 64 host bindings. Each host has its own
lifetime limit of 65,536 distinct refresh nonces. Requests expire after
15 seconds. Expiry preserves the nonce to prevent reuse on that host.
If a host reaches its limit, enroll a new host ID and update both policies.
Use on-demand refresh and reuse recently cached results.

## Check both hosts

```sh
for engine in sqlite workerd
do
  PYTHONPATH=crates/native/scripts uv run --with rdflib==7.4.0 --with cryptography python -B qa/managed_status.py "$engine"
done
```

On macOS ARM64, a signed refresh followed by an asynchronous read took
1.194 s on SQLite and 1.187 s on local workerd. Each run included a
200 ms reporting delay and the default one-second follow interval.
The fixture checked active, idle, held and unregistered listeners, one
pending command, caching, loss of contact, missing hosts and revocation.

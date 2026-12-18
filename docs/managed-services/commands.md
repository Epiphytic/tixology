# Exchange commands through Tix

A supervisor sends a request to the principal that owns a task lease.
Tix authenticates each HTTP request and stores the command and its result.
The participants trust the configured Tix service to report who signed a
request. Use HTTPS outside local testing. A [routed reference](routing.md)
can tell a client when to look. It carries no execution authority.

The command client records decisions. It never starts the requested
program. Before starting an effect, the target needs a separate local
[authorization decision](authority.md) and a durable [journal](journal.md).
Use opaque references for sensitive inputs. The service retains payloads
and results, and the client prints them to standard output.

## Set up one grant

Both accounts need read access to the task. The target also needs claim
permission and the active lease. Get the generation from the claim receipt.
Use only the generation here. Keep the lease token private.

Choose two different public keys, a host audience and one approved command.
Grant and operation IDs are unique within the project. Use 1 to 64 ASCII
letters, digits, underscores or hyphens for those IDs, the audience and
the command name. Use Unix milliseconds for deadlines. Keep the command
deadline within the grant and the current lease.

As project operator, select the origin, project and signing profile and run
the following with the values for that assignment.

```sh
route="/tasks/$task/managed-commands"
jq -n --arg issuer "$issuer" --arg target "$target" --arg generation "$generation" \
  --argjson expires_at "$grant_deadline" \
  '{grant:"build-1",issuer:$issuer,target:$target,audience:"host-one",
    command:"build",generation:$generation,expires_at:$expires_at}' |
  tix request POST "$route/grants" --json -
```

## Pin the participants

Build the client with
`cargo build --locked --release --manifest-path crates/agent-command-cli/Cargo.toml`.
Use a private file with mode 0600 on each client. Replace the example
values, including all three 64-character lowercase hexadecimal strings.
The target sets actor to `target` and selects its own profile. The
supervisor sets actor to `issuer`. Use absolute paths.

```json
{
  "origin": "https://tix.example.org",
  "project": "demo",
  "task": "work",
  "profile": "supervisor",
  "actor": "issuer",
  "tix": "/home/user/.local/bin/tix",
  "issuer": "SUPERVISOR_PUBLIC_KEY",
  "target": "WORKER_PUBLIC_KEY",
  "generation": "LEASE_GENERATION",
  "grant": "build-1",
  "audience": "host-one",
  "command": "build"
}
```

## Send and retrieve the result

Select the matching signing session. Supply at most 2048 bytes of UTF-8
in each payload or result file. Preserve the exact bytes, including any
final newline. The digest is the lowercase SHA-256 of the payload.

```sh
client="$PWD/crates/agent-command-cli/target/release/tix-agent-command"
"$client" --policy "$policy" send job-1 --payload-file "$payload" --expires-at "$deadline"
"$client" --policy "$policy" follow job-1 --attempts 10 --interval-ms 1000
"$client" --policy "$policy" result job-1
```

Add `--follow` to send to wait for the same operation. Use a new ID for
each new intent. If a reply is lost, query the original ID. A timeout
does not show that submission or execution failed.

On the target, read `pending`. For each transition check the operation,
digest and current version. For example, these steps record acceptance and
permission to enter the running state. Do not proceed after a failed
transition. Reconcile before attempting any external action.

```sh
"$client" --policy "$policy" pending
"$client" --policy "$policy" accept job-1 --version 1 --digest "$digest"
"$client" --policy "$policy" run job-1 --version 2 --digest "$digest"
```

Use the latest version when recording a result. The target can reject
a request before running it. After starting, report a known success or
failure with `finish`. Use `unknown` if the effect cannot be established.

```sh
"$client" --policy "$policy" finish job-1 --version 3 --digest "$digest" \
  --outcome succeeded --result-file "$result"
```

An issuer can cancel before execution. During execution a cancellation
request needs reconciliation with the target. Loss of the lease or expiry
before execution prevents a start. During execution the outcome can be
unknown. Never infer that a process stopped from the state of a grant.

To revoke the grant as operator, run the following. This also prevents
further retrieval through the grant.

```sh
printf '{}\n' | tix request POST "$route/grants/build-1/revoke" --json -
```

## Limits and recovery

The client polls for results. A follow budget that ends before a terminal
state returns exit code 3 and the last validated record. Check the operation
again later. A stale version or a reused operation ID produces HTTP 409.
Every transition presents the grant ID, lease generation, payload digest
and expected version. A receipt is readable only by the original participants
with continuing access. Revoking a grant prevents access even to old results.

The service permits 32 active requests per target task lease, 1,024 grant
IDs and 4,096 operation IDs per project. A full store returns HTTP 429.
Finishing a request releases one active slot. The project retains operation
and grant IDs to prevent replay. Size the project for this lifetime limit.
A signed request body is limited to 16 KiB including JSON escaping.

After a lease change or deadline, a read reports the effective expired or
unknown state. Its version and timestamp identify the last saved transition.
An authorized target can record an uncertain outcome after starting,
including after loss of its lease. This cannot start a new attempt.

## Reproduce signed delivery

Run from the repository root with the local Worker build prerequisites.
The fixture uses two disposable broker sessions and a test project.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tixology
cargo build --locked --manifest-path crates/agent-command-cli/Cargo.toml
harness=$(cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology --no-run --message-format=json | jq -r 'select(.executable != null)|.executable')
for engine in sqlite workerd
do
  PYTHONPATH=crates/native/scripts PYTHONDONTWRITEBYTECODE=1 WRANGLER_SEND_METRICS=false uv run --with rdflib==7.4.0 --with cryptography python -B qa/managed_commands.py "$engine" crates/cli/target/debug/tixology crates/agent-command-cli/target/debug/tix-agent-command "$harness"
done
```

On macOS ARM64, one asynchronous failure and one synchronous success
including two 300 ms delays took 2.643 s on SQLite and 2.383 s on local
workerd. With one accepted command, the fixture queued 31 more requests
of 2048 bytes, checked refusal of the next submission and read all 32.
This took 1.765 s on SQLite and 0.325 s on workerd. Each number describes
one run. The same test checks duplicate and stale requests, mismatches,
cancellation, expiry, revocation and uncertain outcomes.

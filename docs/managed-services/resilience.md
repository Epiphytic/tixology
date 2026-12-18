# Measure interrupted service and scoped command recovery

Run from the checkout root with the [listener prerequisites](agentd.md) and
the local Worker toolchain. Use fixture accounts only. These checks need
no dev grants. Build tools can fetch dependencies. The command tests use
local servers, disposable signing keys and private test state.

```sh
export PYTHONPATH=crates/native/scripts
python3 -B qa/test_managed_resilience.py
for host in sqlite workerd
do
  uv run --with rdflib==7.4.0 --with cryptography python -B qa/managed_resilience.py "$host"
done
```

Each run prints a JSON report. The ordinary native and Worker conformance
jobs run the same check. The table gives one macOS sample per engine with
debug binaries and Rust 1.100.1. Use the reported limits to detect stalls.
These samples do not predict production latency.

| Measurement | SQLite | Local workerd | Run limit |
|---|---:|---:|---:|
| Listener startup, ms | 66.57 | 73.10 | 10000 |
| Listener restart after kill, ms | 6.24 | 4.38 | 10000 |
| Higher resident memory sample, bytes | 4718592 | 4882432 | 268435456 |
| Higher idle CPU sample, ms | 0 | 0 | 1000 |
| Server restart, ms | 140.82 | 1431.64 | 60000 |
| Signed submission median by project, ms | 92.41 / 72.98 | 9.33 / 9.29 | 10000 per request |
| Signed submission maximum, ms | 149.02 | 13.67 | 10000 |
| First pending read by project, ms | 93.30 / 27.86 | 66.30 / 20.24 | 10000 per request |

The local daemon measurement uses 100 listeners independent of the server.
Measure from spawning the daemon through a matching PID and listener count.
Kill it and reopen the same state. Sample RSS after each two-second idle
window. The CPU delta includes user and system time. Zero means no change
at the resolution of the host counter. The server timer starts after the
crashed process exits and stops when the local host yields its new origin.
It includes the native build check. Reconnect measures one signed queue
read per worker after the server is ready.

## Fault matrix

| Fault | Check and expected evidence |
|---|---|
| Simultaneous supervisors and offline workers | Two scoped issuers each send nine commands to a separate project on one server. Reuse the same operation names across projects. Both queues survive a server kill. |
| Duplicate, expired and malformed input | Refuse a duplicate operation, a past deadline and a malformed event. [Stream tests](../../qa/managed_stream.py) also cover generation changes and gaps. |
| Unauthorized changes | Reject the other project's worker at acceptance and its supervisor at result readback. |
| Dependency failure | One local dependency per project raises a connection error. Each affected command reaches a failed terminal state at version four. |
| Idle parking | The 100-listener process survives idle sampling and restart. The [supervision check](../../qa/managed-supervision/README.md) also reopens drained pools across 16 idle ticks. |
| Lost submission reply | [Control recovery](../../qa/managed_control.py) drops a committed response, fills 32 slots, restarts twice and verifies durable receipts and revocation. |
| Plugin change during a session | [Codex registry fixture](../../qa/codex_release_registry_native.py) refreshes a temporary marketplace. A resumed session keeps its old hook file. A fresh session selects the update. |

Each project verifies eight deterministic SHA-256 tasks. The unit test checks that the
dispatcher records and refuses an attempted model call. The load test sends
only deterministic build requests. Both projects recorded
zero model calls and zero model tokens per verified task. This covers the
fixture dispatcher only. The provider failure is synthetic. The supervisors
are concurrent signed clients. A live model's token cost needs separate
provider usage receipts.

To reproduce the companion checks, run the following with the same Python
path and a local Codex executable. The Codex fixture uses a temporary home.

```sh
cargo test --locked --manifest-path qa/managed-supervision/Cargo.toml
for host in sqlite workerd
do
  for suite in managed_stream managed_control
  do
    uv run --with rdflib==7.4.0 --with cryptography python -B "qa/$suite.py" "$host"
  done
done
PYTHONPATH=qa uv run --with pyte --with ptyprocess python3 -B qa/codex_release_registry_native.py
```

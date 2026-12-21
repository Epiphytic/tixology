# Queue watcher proof of concept

Run one observation from an enrolled checkout with a signer eligible to claim work.
The watcher only reads Tix. A read-only principal may see no eligible tasks.
Use Python 3.11 or later on macOS or Linux. Use a dedicated private state
directory and a trusted local OpenAI-compatible chat endpoint. No server
process, timer or write access is installed.

```sh
mkdir -p -m 700 "$HOME/.local/state/tix-watch"
python3 -B integrations/queue-watcher/watcher.py "$HOME/.local/state/tix-watch/dev.json" --port 8080 --model local
```

Repeat every five minutes. Each call uses the effective origin, project
and principal, the ordinary explained ready queue and up to 1,000 open
items. The latter supply optional acceptance timestamps in microseconds.
A missing age remains unknown. An old acceptance alone never fires an alert.

* Require an eligible unleased claim action, no blockers, positive downstream
  count, positive work and node revisions, and a server observation time.
  Intentional waits, leases, resumptions and nonblocking work do not qualify.
* Require at least three distinct timestamps spanning 1,800 seconds. A gap
  over 660 seconds resets observation. Adjust these thresholds with
  `--observations`, `--seconds` and `--max-gap`. A sample cannot establish
  continuous readiness between polls. A failed read is an error, not a poll.
* A changed work revision, role, downstream count or disappearance from a
  successful sample starts a new observation window. Neither ticket prose
  nor a node version bump alone is a progress signal. A dependency swap
  preserving the count is invisible. Polling cannot detect work outside
  the returned ready window. The watcher refuses a full 100-row window
  because the API supplies no end marker. Narrow the signer scope.
* Only a new alert sends structural evidence to the configured loopback
  endpoint. This includes the task ID, counters and timing. Never point it
  at a proxy or model that forwards sensitive information. A failed model
  call still produces a human alert. Output is JSON on stdout. A crash
  before state replacement can repeat an alert. No background writer runs.

## Optional operator integration

The executable is read-only. In an embedding application, a human may
delegate a specific `(action, task ID)` callback to `correct`. Bind creation
to a dedicated corrective child and revision to the authorized corrective
record. Check current grants, exact target and expected node version inside
the trusted write service. Atomically record the supplied idempotency key
with its receipt. On a stale version stop and review the new state. Never
pass a general signer, grant management or a shell to a model. The model
cannot select an operation, destination or payload. The tests exercise a
fixture writer only.

Run `(cd integrations/queue-watcher && python3 -B -m unittest)` for replay,
deduplication, a local chat protocol fixture, denied and allowed callbacks,
stale versions and retries. The historical MS-06 sample supplies one point.
It starts a baseline and misses the original stall. More observations or
independent operator evidence are needed before drawing a conclusion.

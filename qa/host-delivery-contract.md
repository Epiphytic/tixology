# Host delivery qualification

This evidence covers `phase-p-host-delivery-contract` under `phase-p-host`
and the profiling gate tracked by `tixology-profile-first`. The
[Phase P plan](../docs/superpowers/plans/2026-12-04-scoped-knowledge-graphs.md#p-instrument-the-cli-and-activate-the-plugin-before-phase-0)
requires ordered inputs at delivery, linked child handoffs, revision evidence
and redaction before persistence. The
[existing hook adapter](../integrations/agent-turn/README.md#observed-host-inputs)
captures submissions before delivery and reports gaps for opaque context and
duplicate callbacks. That behavior is shipped. The observations below leave the
assembled-delivery gate open.

| Interface | Qualification evidence |
| --- | --- |
| Codex CLI 0.172.0 `debug prompt-input` | Two offline previews in fresh Codex state directories each returned seven ordered items. The independently loaded revision rule preceded the exact multiline submission at indices 5 and 6. Neither preview carried a thread, turn, parent thread or inference ID on its items. The two invocations had no live handoff or delivery. |
| Codex CLI 0.174.0 disposable Responses provider | A native parent request, child handoff and parent continuation reached a synthetic loopback provider. The child metadata carried its own thread and turn and linked them to the parent thread and turn. The receiver retained ordered, approved fixture text and SHA-256 digests. It redacted tool history and the opaque child handoff before encoding the observations. [Custom Responses provider configuration](https://developers.openai.com/siwc/token-sharing-open-source/codex-app-server) |
| Codex 0.172.0 rollout tracing | The version-pinned recorder describes a shared parent/child bundle with thread, turn and inference evidence. The prepared prompt has base instructions and ordered history. The outgoing request can contain incremental input with a previous-response reference. The writer persists raw requests, tool inputs and results before the reducer runs. This persistence order fails the phase privacy requirement. [Pinned recorder documentation](https://github.com/openai/codex/blob/rust-v0.172.0/codex-rs/rollout-trace/README.md) |
| Codex app-server and ordinary OTel | The locally generated app-server schemas show thread/turn IDs, client inputs and raw **response** item notifications. None of those inspected message types provides an assembled request. Ordinary OTel documents submission and request metadata. [App-server protocol](https://developers.openai.com/codex/app-server), [Codex observability configuration](https://developers.openai.com/codex/config-advanced#observability-and-telemetry) |
| Claude Code 2.1.332 inline OTel request bodies | Anthropic documents `claude_code.api_request_body` with a body and per-attempt `request_body_id`, plus common session/prompt and subagent API-event attributes. The body has system instructions and ordered Messages API input. It can be truncated and Claude redacts prior extended thinking. The synthetic tests cover a proposed in-memory projection. A live join of each body event's agent and prompt IDs to the corresponding handoff remains unverified. [Claude request-body events and correlation](https://code.claude.com/docs/en/monitoring-usage#api-request-body-event) |
| Claude ordinary OTel, detailed beta tracing and file mode | Ordinary request events carry metadata. Detailed beta tracing exposes bounded previews and new context, with tool data possible in that context. File mode writes untruncated raw bodies first. Those surfaces fail the ordered-input or pre-persistence requirement. [Claude trace content and privacy](https://code.claude.com/docs/en/monitoring-usage#content-attributes-under-detailed-beta-tracing) |

## Reproduce the local checks

```sh
python3 -B -m unittest discover -s qa -p test_host_delivery_contract.py -v
codex --version
claude --version
```

To reproduce the preview, use separate empty state and fixture directories
under ignored `target/`. Run this snippet from the worktree root. It prints
role metadata and verifies the two synthetic strings in memory.

```bash
probe=$(mktemp -d "$PWD/target/codex-preview.XXXXXX")
mkdir "$probe/state" "$probe/fixture" "$probe/schema"
for revision in 1 2; do
  role=parent
  if [ "$revision" = 2 ]; then role=child; fi
  rule="Fixture rule revision $revision."
  prompt=$(printf 'Fixture %s line one.\nFixture %s line two.' "$role" "$role")
  printf '%s\n' "$rule" > "$probe/fixture/AGENTS.md"
  (
    cd "$probe/fixture" || exit
    env -i PATH="$PATH" CODEX_HOME="$probe/state" codex debug prompt-input "$prompt"
  ) | python3 -c '
import json, sys
items = json.load(sys.stdin)
rule, prompt = sys.argv[1:]
texts = [[b.get("text", "") for b in i.get("content", [])] for i in items]
rule_at, = [i for i, blocks in enumerate(texts) if any(rule in b for b in blocks)]
prompt_at, = [i for i, blocks in enumerate(texts) if prompt in blocks]
assert rule_at < prompt_at
keys = {"thread_id", "turn_id", "parent_thread_id", "inference_call_id"}
assert not any(keys & i.keys() for i in items)
print(len(items), rule_at, prompt_at, [i.get("role") for i in items])
' "$rule" "$prompt" || exit
done
codex app-server generate-json-schema --experimental --out "$probe/schema"
```

The fixture uses decoded event attributes, synthetic IDs and an independent
handoff map. A child can share its parent's prompt ID and needs its own agent
identity and a matching handoff. Each request attempt keeps its own ID.
The fixture retains exact approved text and SHA-256 of its UTF-8 bytes.
Tool blocks and other unapproved content become ordered redaction
markers before serialization. The SHA-256 values cover the approved blocks
only. The 60 KiB UTF-8 fixture cap is local to QA, distinct from the host's
inline truncation limit. The canary test inspects the serialized record. No
collector, persistent sink or exporter is implemented by this patch.

Five runs projecting and JSON-encoding 10,000 alternating synthetic parent
and child events took 83–88 ms locally, with an 83 ms median and 5,900,000
bytes of encoded records per run. This measures the Python QA projection.

```sh
PYTHONPATH=qa python3 -B - <<'PY'
import json
from time import perf_counter
from host_delivery_contract import observe
from test_host_delivery_contract import CHILD, HANDOFFS, PARENT, PUBLIC, RULE_V1, RULE_V2, request

events = [
    request("attempt-1", PARENT, RULE_V1),
    request("attempt-2", CHILD, RULE_V2, child=True),
]
for _ in range(5):
    start = perf_counter()
    size = 0
    for i in range(10_000):
        record = observe("claude-inline", events[i % 2], PUBLIC, HANDOFFS)
        size += len(json.dumps(record).encode("utf-8"))
    print(round((perf_counter() - start) * 1000), "ms,", size, "bytes")
PY
```

## Codex disposable provider

```sh
python3 -B qa/codex_delivery_probe.py
TIX_RUN_CODEX_DELIVERY_PROBE=1 python3 -B -m unittest discover -s qa -p test_codex_delivery_probe.py -v
```

The probe launches the installed CLI with a fresh temporary home and workspace,
`--ephemeral`, a custom HTTP Responses provider, and no provider credentials.
The mock binds to loopback, returns a synthetic native `spawn_agent` tool call,
then supplies fixture responses to the child and the parent continuation.
The first receiver allows up to eight requests of 1 MiB each. It keeps the
reduced records in memory and prints only a summary. The CLI's session output
goes to the null device. The probe disables plugins and analytics and leaves
rollout tracing and telemetry export off in its disposable settings. Run it
where managed configuration permits that isolation.

The reducer preserves the order of the parent rule and submission and computes
SHA-256 over their exact UTF-8 text. It marks a rule extracted from a larger
document and marks omitted spans in that document. Tool definitions are outside
the ordered-input evidence. It checks the child-to-parent
link using the thread and turn IDs from `x-codex-turn-metadata`. Receipt numbers
identify observations within this fixture. The provider does not establish a
host inference attempt ID. The HTTP turn metadata was observed on CLI 0.174.0.
The custom provider configuration is documented. The observed header fields
need rechecking on upgrades, along with the `multi_agent_v2` flag, native
`collaboration.spawn_agent` tool schema and mock SSE sequence. The receiver
checks that the child's `agent_message` includes the exact synthetic marker
inside its `encrypted_content` block. It retains a Boolean match and a redaction
marker. Parent tool arguments and output are redacted too. It reports a gap for requests referencing
prior context through a response or conversation ID.

Five runs of `python3 -B qa/codex_delivery_probe.py` on CLI 0.174.0 each
observed three requests in 648–677 ms wall time. This includes CLI launch and
listener shutdown.

This exercises the real CLI request path to a mock provider. Managed-provider
delivery, full child context, authenticated retry and overhead evidence remain
pending.

## Managed route observations

The tests below check the metadata preflight with synthetic events.

```sh
python3 -B -m unittest discover -s qa -p test_claude_delivery_preflight.py -v
```

The preflight starts a loopback-only, memory-only receiver and enables
metadata logs for a disposable Claude session. It checks for a randomly
marked prompt event and rejects body events or unredacted prompt and response
attributes in matching records. It discards session output and event data.
A positive result verifies the route for this metadata probe. Inline
collection still requires an authorized disposable environment with verified
local routing.

On Claude Code 2.1.332, the metadata preflight received no matching loopback
events. A separate metadata-only debug run reported that managed settings
owned the OTLP destination and discarded the local override. A managed
collector can receive the session’s standard account metadata from the
preflight. Two earlier
inline attempts used only synthetic inputs before the effective route was
confirmed. The configured exporter may have delivered those synthetic events
to the managed collector. Inline attempts stopped after the routing result.

An administrator needs to provide a disposable authenticated profile or host
whose approved OTLP configuration permits loopback export. Claude's documented
shell configuration can set the endpoint when that destination is available.
Managed settings on this profile prevent a shell or per-signal override.
[Claude Code managed OTLP destinations](https://code.claude.com/docs/en/monitoring-usage#how-managed-settings-lock-the-otlp-destination)

With authorized routing confirmed, run a fresh synthetic Claude parent and
child with an in-memory first receiver. Assert that it persists only filtered
records and discards response-body events. Compare
the system/user text and role positions to the fixture oracle, exercise two
children with the same prompt ID and a retry, and verify explicit gaps for
truncation, unbound requests and redactions. Use out-of-band lifecycle IDs for
the join. If the host omits a reliable child link, record the missing link.
A console exporter, a raw spool and operator transcripts are outside this probe.
Recheck these properties on each host-version change.

The QA patch changes neither storage host. The release gate still needs the
real completion, retry, timing and overhead evidence specified in Phase P.
The probe covers the disposable Codex provider only. Managed Codex delivery
still needs a supported first-receiver interface with the same privacy properties.
An independent Claude auto-mode review ran all seven synthetic tests and the benchmark. Each of its five runs encoded 5,900,000 bytes in 78–80 ms. The preview fixture sits beneath the repository root, so inherited repository instructions can affect the observed item count and offsets. The projection uses synthetic correlation identifiers; a persistent collector would also need an explicit identifier-retention policy.

## Isolated host telemetry after PR 95

The probes use Claude Code 2.1.332 and Codex CLI 0.174.0 on macOS 26.6
arm64. They start each host with a disposable profile. Each synthetic model
provider and OTLP receiver listens on a different loopback port. The
receivers use a fresh bearer for each run and check it before reading an
export. The Codex header-helper file reads its bearer from the process
environment.

The Claude probe uses `--bare`, `--no-session-persistence` and a synthetic
Messages API key. Before each inline run, the probe checks that metadata
reaches the loopback receiver with body export off. Both probes set model
and OTLP destinations to loopback and set HTTP proxy variables to a closed
local port. They verify the requests and exports that arrive at the
configured listeners. The operating system rejected the sandbox setup. The
tests do not observe direct sockets, DNS requests or clients that ignore the
proxy variables. They exercise only the private loopback fixtures.

The receivers hold source bytes in memory during decode and projection.
They cap each encoded and decoded batch at 1 MiB. The Claude projection
caps each request body at 60 KiB. It keeps approved synthetic text, role
positions, SHA-256 digests and redaction markers. The receiver discards
response body content and keeps response identifiers for the request join.
The Codex receiver projects its records to event names and Boolean values.
An audit scans the serialized projected records for fixture canaries. A
test sends an authenticated export and injects a canary into the projected
record. The audit finds the canary. The receivers use no spool.

The Claude probe scans ordinary files in its disposable profile. The
Codex probe scans its disposable `CODEX_HOME` and header-helper directory.
The scans found zero fixture canaries in these files. A test writes a
canary in plain text and in JSON and verifies that the scan finds each.

| Capability | Installed-host evidence |
| --- | --- |
| Claude assembled parent input | Two `api_request_body` events joined to two `api_response_body` events by `request_body_id`. The responses joined to provider receipts by `request_id`. The provider and collector applied the same projection. The comparison covers the projected fields. A separate check compares the approved system rule and user submission with the fixture roles, text and expected digests. The continuation had redaction markers for assistant tool input and user tool output. |
| Claude child input and handoff | The supported private `--bare` fixture offered Bash. It did not offer `Agent` or `Task`. The receiver found zero child request-body events. The separate projection tests exercise explicit child links and reject a shared prompt ID on its own. [Claude CLI modes](https://code.claude.com/docs/en/cli-reference) |
| Claude attempts and event identity | The provider dropped the first connection. The collector retained three request-body events with distinct attempt IDs. Two joined to successful responses. One had no response. Each retained event had a session ID and event sequence. |
| Collector delivery | Both hosts completed their model requests with a bad exporter bearer. The receiver counted HTTP 401 rejections and accepted zero exports. With a correct Codex bearer, it counted zero authentication rejections. After the receiver dropped the Claude export acknowledgment, both Claude model requests completed. The observed run made one export. The test checks for zero duplicate events in this case. The separate replay test checks that the receiver keeps one effect if the sender retries. An export to the wrong path gets HTTP 404 and increments a separate count. |
| Codex OTLP | Three `codex.api_request` records had attempt attributes. None had an `inference_call_id` or a `thread_id` and `turn_id` pair. In one run, two of four `codex.agent_communication` records had a sender thread, a receiver thread and a communication ID. In another run, one of two had all three fields. The test checks that at least one record has all three fields. The prompt event contained no prompt canary. Two OTLP records in the observed run carried the handoff canary with `otel.log_user_prompt=false`. Codex OTLP can contain handoff text. The projected records contained zero fixture canaries. These OTLP records provided no assembled request fields or exact join between the handoff and an inference attempt. [Codex telemetry settings](https://developers.openai.com/codex/config-advanced#observability-and-telemetry) |
| Codex native child delivery | In the same run, the custom loopback Responses provider received three requests. It verified the synthetic child handoff and the child-to-parent thread and turn link. The provider route supplied neither the full attached child context nor an inference attempt ID. |

Phase P still needs an approved full-tool Claude loopback fixture. It must
show native child delivery, join each child request attempt to its parent
handoff, and compare the ordered child context. Codex still needs an
approved managed-provider first receiver with the required order, correlation
and privacy properties. This work covered the custom loopback provider.
The fixture uses no development or production tix.

### Run the checks

Run these commands from the repository root.

```sh
claude --version
codex --version
TIX_RUN_CLAUDE_TELEMETRY=1 TIX_RUN_CODEX_DELIVERY_PROBE=1 python3 -B -m unittest discover -s qa -p 'test*probe.py' -v
TIX_RUN_CODEX_DELIVERY_PROBE=1 python3 -B -m unittest discover -s qa -p 'test*delivery*.py' -v
for mode in off metadata inline auth-failure lost-ack provider-drop codex codex-auth-failure; do
  python3 -B qa/host_telemetry_probe.py "$mode" || exit
done
```

### Measure the fixture

Run five pairs of the same two-request Claude workload. Each pair runs
`off` first and `inline` second. Each sample includes listener setup,
host startup, the model requests and the profile scan. The timer stops
before listener shutdown. The metadata preflight runs before each inline
sample outside the timer. The script prints milliseconds, accepted OTLP
wire bytes and projected JSON bytes for each sample. The last line gives
the two byte counts for one Codex run.

```sh
PYTHONPATH=qa python3 -B - <<'PY'
from statistics import median
from host_telemetry_probe import fixture, codex_fixture

samples = {"off": [], "inline": []}
for _ in range(5):
    for mode in samples:
        report = fixture(mode)
        assert report["exit"] == 0 and report["provider"]["completed"] == 2, report
        telemetry = report["telemetry"]
        if mode == "off":
            assert not telemetry["events"] and telemetry["accepted_wire_bytes"] == 0, report
        else:
            assert report["comparison"]["projected_inputs_match_provider"], report
        samples[mode].append(report["wall_ms"])
        print(mode, report["wall_ms"], telemetry["accepted_wire_bytes"], telemetry["projected_json_bytes"])
for mode, times in samples.items():
    print(mode, min(times), median(times), max(times), "ms")
report = codex_fixture()
assert report["provider"]["result"] == "qualified_synthetic_delivery", report
telemetry = report["telemetry"]
print("codex", telemetry["accepted_wire_bytes"], telemetry["projected_json_bytes"])
PY
```

One run measured 187–205 ms for `off` with a 202 ms median and 193–253 ms
for `inline` with a 247 ms median. The samples do not establish an overhead
limit. Each inline sample accepted 26,507 wire bytes and encoded 3,065
projected bytes. The Codex sample accepted 63,480 wire bytes and encoded 6,287
projected bytes. Fields from the host can change the byte counts.

The independent Claude Opus review of `794d89b` ran the synthetic tests.
It found gaps in the route claim, privacy checks, measurement reproduction
and authentication evidence. It did not run the installed hosts. Independent
review of the revised checks and reconciliation of both repository ontologies
are pending.

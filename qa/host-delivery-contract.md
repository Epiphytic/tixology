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

## Pending independent evidence

The loopback listener binds successfully on the current host. Before enabling
inline request bodies, check that a fresh synthetic session can deliver
metadata to the local receiver.

```sh
python3 -B -m unittest discover -s qa -p test_claude_delivery_preflight.py -v
python3 -B qa/claude_delivery_preflight.py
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

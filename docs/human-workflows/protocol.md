# HID protocol version 1

A Human Interaction Daemon (HID) sends one bounded JSON request per frame.
The trusted controller supplies an exact authenticated workspace binding
from the transport. The binding pins origin, project, subtree, principal
and grant. The request has no actor, binding, credential, or consent fields.

```json
{"version":1,"operation_id":"capture-42","method":"capture","params":{"title":"Review the proposal"}}
```

A successful response contains the same operation ID, a result kind and a
data object. An accepted result requires the trusted adapter to confirm the
effect. An observation reports state and a suggestion describes a proposal.
Neither authorizes an effect.

```json
{"version":1,"operation_id":"capture-42","result":{"kind":"accepted","data":{}}}
```

Errors contain the safe operation ID if it could be parsed, or null otherwise.
They expose a typed code without raw backend errors, credentials or ticket
text.

```json
{"version":1,"operation_id":"capture-42","error":{"code":"consent_required"}}
```

Operation IDs and opaque preview IDs permit 1–128 ASCII letters, digits,
hyphens and underscores. The request is at most 32 KiB. Unknown fields,
unsupported versions, and unsupported methods are rejected. Optional
parameters are omitted when absent. Positive revision numbers must be safe
JSON integers. Text limits count UTF-8 bytes.

| Method | Parameters | Result |
| --- | --- | --- |
| `capabilities` | Empty object | Observation with protocol method names |
| `sync` | Optional `cursor`, up to 512 printable ASCII bytes | Observation |
| `availability` | Empty object | Observation |
| `recommend` | Optional `limit`, 1–50 | Suggestion |
| `checkin` | `text`, up to 8,192 bytes | Suggestion |
| `scope` | `task`, native task ID | Observation |
| `notifications` | Optional `cursor`, up to 512 printable ASCII bytes | Observation |
| `capture` | `title`, up to 512 bytes, and optional `text`, up to 8,192 bytes | Accepted |
| `claim` | `task` and `expected_version` | Accepted |
| `update` | `task`, `expected_version`, and `title`, up to 512 bytes | Accepted |
| `delegate` | `task`, `recipient` as a 64-digit lowercase public-key hex string, and `grant` as a grant ID | Accepted |
| `decision_request` | `task` and `prompt`, up to 8,192 bytes | Accepted |
| `confirm_checkin` | `preview`, an opaque ID for the previously reviewed check-in | Accepted |

Capability discovery reports the operations supported by the adapter. Each call still requires
authorization for the exact binding and operation. The adapter resolves
the task and canonical branch against the authoritative project.
A check-in correction starts a fresh preview. Confirmation must resolve
the exact retained preview under the same binding.

## Authorization, consent, and recovery

The controller rechecks authorization before consulting operation receipts.
For a new accepted operation it must verify an explicit consent decision
received independently from the requesting device payload. Bind consent to
the exact authenticated binding, operation ID and normalized typed intent.
The Rust API provides `Request::intent_digest` for this comparison. The
digest is SHA-256 over ASCII `tix-hid-intent-v1`, a NUL byte, then compact
UTF-8 JSON `{"method":...,"params":{...}}` in that top-level key order.
Sort ASCII parameter keys ascending and omit absent optional fields. Use
normal JSON string escaping. When parsing repeated JSON keys, both reference
implementations use the final value. Consent always applies to the parsed
and displayed intent. The shared vectors include digest examples. The
adapter must enforce current scoped authorization and expected version
where the effect is applied.

The controller sends observational and suggestion requests to a read-only
adapter. Ticket titles, bodies, prompts, and check-in text are data even
when they contain commands or consent claims. Keep action credentials and
controller consent outside any model context. A model or model-free
recommender can return a suggestion. Execution still requires its own
accepted operation and trusted consent.

The journal reserves the binding and operation ID before consuming an
unexpired, one-use human consent decision or dispatching an effect. A
definitive consent denial releases the unused slot. On a crash after
reservation, hold the slot pending until a trusted lookup confirms the
outcome. A matching completed retry returns its prior outcome without
executing again. Reusing the ID with a different typed intent returns
`conflict`. A matching pending retry invokes reconciliation only. If the
adapter cannot confirm settlement, the operation remains pending and
returns `outcome_unknown`. An independent authorized review can resolve the
outcome. Do not retry an uncertain effect with a new ID. A controller must
use a persistent atomic journal and an adapter
that confirms an operation’s identity and outcome to support retries across
restarts. Retain only the minimum outcome data needed for authorized
reconciliation in that private journal. The Rust `MemoryJournal` is
bounded at 1,024 effects and process-local. At capacity it fails closed.
Use it for conformance fixtures. Pending effects are never automatically
evicted because absence after eviction would permit duplicate execution.

Version 1 error codes include `invalid_request`, `unsupported_version`,
`unsupported_method`, `unauthenticated`, `forbidden`, `consent_required`,
`conflict`, `unavailable`, and `outcome_unknown`. Payment, sending,
booking, and Git commit or push require separate service-authority
contracts.

## Conformance

`clients/human/protocol-v1.json` contains ordered request and response
vectors. The fixture’s authorization and consent values are injected on the
controller side and never included in a request. The Rust model-free
adapter exercises the shared vectors, additional binding isolation and
uncertain settlement.

```sh
cargo test --locked --manifest-path crates/cli/Cargo.toml --lib human_protocol
```

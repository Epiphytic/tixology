# Shared task estimates

A task for a person, an agent or both can carry an optional `human_work`
object in its ticket document. The following example uses version 1.

```json
{
  "ticket_schema_version": 1,
  "human_work": {
    "version": 1,
    "provenance": "estimated",
    "difficulty": 6,
    "cognitive_demand": 8,
    "emotional_cost": 0,
    "relative_reward": 7,
    "social_effort": null,
    "context": ["desk", "offline"],
    "required_skills": ["rust"],
    "setup_minutes": 5,
    "duration_minutes": 60,
    "minimum_session_minutes": 20,
    "interruptibility": true,
    "earliest_start": "2027-02-04T09:00:00-08:00",
    "soft_deadline": "2027-02-04T11:00:00-08:00",
    "hard_deadline": "2027-02-04T12:00:00-08:00",
    "recurrence": {"unit": "week", "interval": 2},
    "delay_consequences": ["missed_release"],
    "monetary_cost": {"currency": "CAD", "amount_minor": 500},
    "expected_return": {
      "currency": "CAD",
      "amount_minor": 800,
      "timing": "2027-02-15T00:00:00Z",
      "confidence_percent": 40
    }
  }
}
```

## Interpretation

The extension requires `version` equal to 1 and a single `provenance` for the
estimates. Use `authored` for declared requirements, `estimated` for forecasts,
`observed` for measured task characteristics and `imported` for external data.
Ticket history supplies attribution. Keep personal preferences, health,
availability, individual finances and identifying details out of shared
tickets. Use general task labels even when only one person works on the task.

Omit any optional field to leave it unspecified. Use JSON `null` for an
explicit unknown, zero for a known zero, and an empty list for no applicable
tags. Keep each estimate independent. High reward can coexist with high cost.
All numeric values are integers.

| Field | Meaning and bounds |
| --- | --- |
| `difficulty`, `cognitive_demand` | 1–10 from routine to difficult and from light to sustained mental demand, respectively |
| `physical_effort`, `social_effort`, `activation_cost` | 0–10 from none to high physical exertion, interaction and effort to start, respectively |
| `emotional_cost`, `relative_reward` | 0–10 from none to high emotional load and nonfinancial payoff, respectively |
| `context`, `required_skills`, `delay_consequences` | Up to 32 task labels per list. Each label has 1–128 ASCII letters, digits, underscores or hyphens. Use shared labels for settings, skills and likely effects of delay |
| `setup_minutes`, `duration_minutes`, `minimum_session_minutes` | 0–525600 minutes per estimate. Setup precedes active work. Minimum uninterrupted work cannot exceed total active work |
| `interruptibility` | Boolean indicating whether work can pause after a minimum session |
| `earliest_start`, `soft_deadline`, `hard_deadline` | Earliest feasible start, preferred finish and latest allowed finish. Known boundaries must be ordered by instant, with equality allowed |
| `recurrence` | Object requiring `unit` of `day`, `week`, `month` or `year` and `interval` of 1–65535 units between starts |
| `monetary_cost`, `expected_return` | Separate gross outlay and anticipated receipt for one occurrence. Neither establishes spending permission |

Use RFC 3339 timestamps with an explicit numeric UTC offset or `Z` for every
time including monetary timing. Unknown offset `-00:00` is invalid. The
offset describes that occurrence only. A recurrence records cadence without
generating future dates or inferring daylight saving rules.

Each known monetary object requires a three-letter uppercase currency code
and `amount_minor` of 0–9007199254740991 minor units. Use the currency's
standard scale, so 500 CAD minor units means CAD 5.00. Validation checks
code shape only. Optional `timing` indicates the expected transaction instant.
Optional `confidence_percent` ranges from 0 to 100 and estimates confidence
in that outcome. No conversion or netting is implied.

## Compatibility

Use `ticket_fields::read(document, "human_work")` for legacy and version 1
ticket documents. The original JSON remains authoritative. Typed patches
replace the entire extension. Changed estimates reject unsupported extension
versions and unknown keys. Unrelated edits preserve existing opaque data.
These estimates do not change eligibility, priority, deadlines enforced by
other workflows or the ticket's top-level skill requirements.

## Visibility and rollout

Every authorized ticket reader can see the entire extension. A writer
declares the provenance of the estimates. It is possible to import a
previously observed value, so the importer preserves this declaration.
Tix cannot verify the source or determine whether a number describes a
person. Use only task-level values. When the amount or currency is unknown,
set the entire monetary field to `null` or omit it.

Deploy support across all writers before relying on validation. Older
servers reject this field in typed proposals and may accept unvalidated
values in direct document writes. The version 1 key set is fixed. Future
keys require a new version. New writes require either a legacy ticket
document without a schema version or `ticket_schema_version: 1`. Existing
unrecognized values can remain unchanged under their original schema.

A Beads import that replaces a task document also replaces its estimates.
If the incoming document omits them, local estimates disappear. Keep the
authoritative values in the source when using replacement imports.

## Host verification

Run `python3 qa/human_work.py` for disposable SQLite and workerd hosts.
No new routes or storage migrations are needed. The existing document
write routes validate changed estimates and planning metadata. The
planning gate also applies at claim time. Unlike replaceable estimates,
an existing planning marker survives a Beads refresh that omits it.

Each row summarizes 20 sequential signed GET requests, including local
signing and connection setup. The two fixtures differ in title and ID as
well as metadata. These are local observations, without a latency target.

| Host | Fixture | Response bytes | Median ms | Maximum ms |
| --- | --- | ---: | ---: | ---: |
| SQLite | build | 108 | 25.24 | 27.59 |
| SQLite | draft | 262 | 24.51 | 27.87 |
| workerd | build | 108 | 6.94 | 7.83 |
| workerd | draft | 262 | 7.19 | 10.89 |

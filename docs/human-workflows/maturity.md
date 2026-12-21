# Planning maturity

Use `document.planning_maturity` to distinguish a desired outcome from a
specific next action. Capture a title without requiring descriptions,
estimates or acceptance criteria by adding this metadata to the task
document when creating the node.

```json
{
  "planning_maturity": {
    "version": 1,
    "kind": "outcome",
    "maturity": "captured"
  }
}
```

| Maturity | Meaning |
| --- | --- |
| `captured` | The title records an idea for later consideration. |
| `unscoped` | The idea needs clarification before a plan is possible. |
| `scoping` | The goal is being clarified or partially decomposed. |
| `scoped` | The intended result is understood. A concrete action may still need selection. |
| `executable` | A specific action can be undertaken when its other prerequisites hold. |

An `outcome` can have any of the first four states. An `action` can have
any of the five. For example, a partially decomposed outcome can remain
in `scoping` while a child titled “List deployment constraints” carries
`{"version":1,"kind":"action","maturity":"executable"}` in its own
`planning_maturity`. The child does not inherit the parent's planning state.
Adding a child never changes the parent automatically.

Read the current document and replace the planning object when the scope
changes, preserving other fields and using the usual version check.
Intermediate states may be skipped or revisited. Replacing a planned
document must retain the field. Beads refreshes that omit it preserve the
local value. A task with an active work lease, pending detached review or
workflow pin cannot move from executable work back into planning.

Maturity is independent of lifecycle progress. Making a task executable
does not accept, claim or complete it. Only executable actions pass the
planning check for dispatch. Other checks including prerequisites, role
permissions, acceptance, holds and capacity still apply. Read the document
to inspect the plan and use `tix why ID` for ordinary claim blockers.
`planning_required` indicates more scoping is needed.

The field is optional on legacy and version 1 ticket documents. A task
without this field retains ordinary dispatch semantics, even if it only
has a title. Clients capturing ideas must supply the explicit object.
The version 1 object requires exactly the three keys shown above. Unknown
versions, extra keys, null and executable outcomes are invalid. Older
servers do not enforce this opt-in, so deploy support across dispatch
hosts before relying on it.

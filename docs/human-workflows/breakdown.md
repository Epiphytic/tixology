# Review a partial plan

Use `preview(graph, draft)` in `clients/human/breakdown.mjs` against one
complete authorized project projection. The controller supplies origin,
project, a complete flag, nodes with lifecycle status and version, and
dependency pairs in consumer, prerequisite order. A partial graph cannot
establish that a proposed change is acyclic.

Choose an open outcome by ID as the parent. For a fifteen-minute scoping
session, this draft leaves one concrete task and one new planning branch.

```json
{
  "parent": "move",
  "decision": "rescope",
  "children": [
    {"id":"date","kind":"action","title":"Choose moving date"},
    {"id":"packing","kind":"outcome","title":"Pack the apartment"}
  ],
  "edges": [["packing","date"]]
}
```

Review all new children, dependency pairs and the parent revision. The
packing outcome gets its own executable scoping action. Existing work is
retained, including the earlier scoping action. Completing any child
leaves the outcome open for separate review.

Other decisions include `execute` with an action containing an ID and
title, `defer` with a UTC until time, `delegate` with a proposed principal,
and `abandon`. These record reversible planning intentions. They confer no
grants and perform no claim, cancellation or external action. Choose
`rescope` again to revisit the decision.

After explicit confirmation, call `approve(review, currentGraph)` with a
fresh read in the same order. It consumes the in-memory review and returns
the proposed projection. Discard reviews on logout or grant changes.
Only a trusted controller may submit the reviewed changes through signed
project operations. Recheck each version and permission and reconcile
partial results before retrying. A local version increment predicts a
single edit and must be replaced with actual server evidence.

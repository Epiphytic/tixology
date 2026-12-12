# Local assertions

Submit a JSON file with `tix suggest FILE`.

```json
{"kind":"ontology_patch","destination":"/spec/project/","source":"notes","expected_version":0,"add":"<urn:b> <urn:tixology:relation:supersedes> <urn:a> .","retract":""}
```

Use a fresh source per competing claim. Include evidence in its Turtle.
Approval reserves the binding for patches, even after retracting the
last triple. Use the current version for later edits. Add only new
triples and retract only existing ones. Blank nodes are unsupported.

Review with `tix approvals show ID`. Approval rechecks schema and records
the resulting Turtle SHA-256. Only readers of the applied pin see it.

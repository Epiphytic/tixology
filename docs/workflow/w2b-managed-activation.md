# Managed workflow activation

The host operator enrolls a project in managed activation by including its project ID in the build variable `TIXOLOGY_MANAGED_WORKFLOW_POLICY`. The variable takes one JSON object with these fields.

| Field | Value |
| --- | --- |
| `harness_version` | Exact version of the harness plugin |
| `harness_sha256` | Lowercase SHA-256 of the harness artifact |
| `engine_revision` | Lowercase SHA-256 identifying the exact engine build inputs |
| `projects` | Object mapping a project ID to its approved qualification report hashes |

An empty array enrolls a project with no approved reports. Use the same policy for native and Worker builds. The build operator must supply the actual artifact identities, including the runtime features and storage schema in the engine inputs. Keep the managed project entry across replacement builds. The first successful project write on a configured host records the enrollment. Removing the build policy from an enrolled project blocks new pins until a matching policy is restored. Projects outside the policy that have never enrolled retain their existing behavior.

Run the qualifying fixtures on disposable native SQLite and workerd hosts. For every transition in the canonical package, retain a trace that demonstrates the expected behavior and a trace that demonstrates a fail-closed case. Run these cases with the optional gates enabled and disabled. Record any gate-driven refusal as an expected result where the transition cannot succeed in that fixture mode. Verify the runs and retain their traces before approving the report. The deployment build trusts the operator's allowlist of report hashes. The server checks the report identity, runtime binding, and coverage. The server does not execute the fixtures or fetch trace artifacts during activation.

A qualification report is a UTF-8 JSON document. Use the following fields.

| Field | Value |
| --- | --- |
| `project` | Project ID used in the policy |
| `package_digest` | Canonical SHA-256 of the exact Turtle package |
| `harness_version` and `harness_sha256` | The exact harness plugin build |
| `engine_version` and `engine_revision` | The server's domain engine version and the exact engine input digest used in the policy |
| `cases` | Array with one entry for every canonical package transition |

Each case contains `transition` with the full transition IRI, `sqlite`, and `workerd`. Each host object contains `disabled` and `enabled`. Each gate mode contains a two-element array of trace SHA-256 values in order of expected behavior and fail-closed behavior. Trace hashes within a report must be distinct. Unknown fields, repeated or missing transitions, and malformed hashes are rejected. The qualification report and the enclosing activation request must fit within the existing 64 KiB request limit. A compact report for the 52-transition working package fits in one request.

An administrator uses the signed `POST /projects/PROJECT/workflow/activations` endpoint to select the qualified digest. Send the existing `workflow`, `digest`, `expected_generation` and `idempotency_key` fields with `qualification_report`, a JSON string containing the exact report bytes. Hash the contents of that string before its escaping for transport. The receipt includes `qualification_report_sha256`. The administrator's activation list reports the hash and whether the qualification is current. A signed deactivation uses a null digest and omits the report. To roll back future selections, activate an earlier digest using a qualification that is still current.

The activation applies to new workflow pins. Existing task pins, package source, and replay receipts remain in storage. Existing migration rules require the current qualified target, an identical workflow contract and state, and an eligible early-stage task. A migration that cannot preserve the task's review and work evidence is refused. Staged and preview workflow execution still requires the runtime support for the exact package.

The disposable-host test in `qa/workflow_managed_activation.py` uses synthetic trace digests to exercise validation and persistence. Its `--fixture-policy` output is for test builds.

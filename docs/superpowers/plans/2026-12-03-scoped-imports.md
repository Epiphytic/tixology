# Scoped import implementation plan

Implement the [approved import contract](../specs/2026-12-03-scoped-imports-design.md) through the existing authenticated native and Durable Object dispatchers.

1. Add failing signed HTTP fixtures for the seven original issues and each repository graph. Test ordinary and sync defaults, explicit overrides, rollback, grant revocation, external dependency visibility, leased tasks, and replay. Keep the historical Beads fixture immutable as live task tracking advances.
2. Add shared import envelope validation, policy decisions, clock comparison and versioned storage in the domain crate. Apply migration and dispatch inside the existing host transactions. Check conflicting records only after resolving destination and reference authorization.
3. Parse Beads issue arrays, individual issues and JSONL. Project authorized records to scheduler tasks, preserve source metadata and dependency ownership, and emit committed task changes. Test native edits, omitted dependencies, and lifecycle transitions.
4. Parse bounded Turtle graphs, preserve terms and blank-node equivalence, check local references, and export filtered assertions per source. Run the same import and export checks against local workerd.
5. Add the CLI file and stdin transport, explicit sync and policy options. Verify the signature covers the exact envelope bytes.
6. Run Claude auto review for the plan and implementation phases. Run shared conformance, lint and profiling, reconcile the specification and history ontologies, and open a verified implementation PR.

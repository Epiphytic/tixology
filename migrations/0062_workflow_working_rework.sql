-- Project role retirement from accepted signed work. Preserve the originally
-- recorded lease expiry and its append-only renewals for exact receipt replay.
CREATE VIEW workflow_working_lease_fences AS
WITH finished AS (
    SELECT task_id, lease_role AS role, lease_generation AS generation,
           MIN(recorded_at) AS retired_at
    FROM workflow_working_role_events
    WHERE transition IN (
        'https://tixology.dev/workflows/reviewed-build#submit-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-transition',
        'https://tixology.dev/workflows/reviewed-build#approve-technical-with-gate-transition',
        'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
        'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition'
    )
    GROUP BY task_id, lease_role, lease_generation
)
SELECT lease.*, finished.retired_at,
       MIN(lease.effective_expires_at, COALESCE(finished.retired_at, lease.effective_expires_at)) AS active_until
FROM workflow_working_effective_leases lease
LEFT JOIN finished USING (task_id, role, generation);

-- The ordinal is derived from accepted review changes. A client cannot choose
-- the rejected round, artifact or rejecting role with a provisioning request.
CREATE VIEW workflow_working_rework_rounds AS
SELECT event.task_id,
       ROW_NUMBER() OVER (PARTITION BY event.task_id ORDER BY event.sequence) AS round,
       event.sequence, event.event_id, event.digest, event.work_revision,
       event.recorded_at, review.artifact_event_id, review.role, review.actor,
       review.grant_id, review.authority_lineage
FROM workflow_working_role_events event
JOIN workflow_working_reviews review ON review.task_id = event.task_id
    AND review.event_id = event.event_id AND review.disposition = 'request-changes'
WHERE event.transition IN (
    'https://tixology.dev/workflows/reviewed-build#request-ontology-changes-transition',
    'https://tixology.dev/workflows/reviewed-build#request-technical-changes-transition'
);

CREATE TABLE workflow_working_rework_bindings (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    round INTEGER NOT NULL CHECK (round BETWEEN 1 AND 7),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    rejection_event_id TEXT NOT NULL,
    artifact_event_id TEXT NOT NULL,
    origin_role TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES workflow_lifecycle_staged_admissions(digest),
    work_revision INTEGER NOT NULL,
    issuer TEXT NOT NULL,
    builder TEXT NOT NULL,
    grant_id TEXT NOT NULL UNIQUE REFERENCES workflow_enrollment_grants(grant_id),
    provision_key TEXT NOT NULL,
    provision_event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, round, generation),
    UNIQUE (issuer, provision_key),
    FOREIGN KEY (task_id, rejection_event_id) REFERENCES workflow_working_reviews(task_id, event_id),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (issuer, provision_key) REFERENCES task_handoffs(principal, idempotency_key)
);

CREATE TRIGGER workflow_working_rework_binding_guard BEFORE INSERT ON workflow_working_rework_bindings
WHEN NEW.generation <> COALESCE((SELECT MAX(generation) FROM workflow_working_rework_bindings
    WHERE task_id = NEW.task_id AND round = NEW.round), 0) + 1
OR EXISTS (SELECT 1 FROM workflow_working_rework_bindings
    WHERE grant_id = NEW.grant_id OR provision_event_id = NEW.provision_event_id
       OR (issuer = NEW.issuer AND provision_key = NEW.provision_key))
OR NOT EXISTS (
    SELECT 1 FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1 AND node.accepted_by IS NOT NULL
    JOIN task_work_state work ON work.task_id = pin.task_id AND work.pending_revision IS NULL
    JOIN workflow_working_rework_rounds rejection ON rejection.task_id = pin.task_id
        AND rejection.round = NEW.round AND rejection.event_id = NEW.rejection_event_id
        AND rejection.artifact_event_id = NEW.artifact_event_id AND rejection.role = NEW.origin_role
        AND rejection.digest = pin.digest AND rejection.work_revision = work.effective_revision
        AND rejection.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
    JOIN workflow_enrollment_grants scope ON scope.grant_id = NEW.grant_id AND scope.task_id = pin.task_id
        AND scope.digest = pin.digest AND scope.work_revision = work.effective_revision
    JOIN grants grant ON grant.id = scope.grant_id AND grant.issuer = NEW.issuer AND grant.recipient = NEW.builder
        AND grant.tree = 'task' AND grant.branch = node.path AND grant.actions = 4 AND grant.delegable = 0
        AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    JOIN task_handoffs provision ON provision.principal = NEW.issuer AND provision.idempotency_key = NEW.provision_key
    WHERE pin.task_id = NEW.task_id AND pin.digest = NEW.digest AND pin.enrollment_issuer = NEW.issuer
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#rework-enrollment'
      AND work.effective_revision = NEW.work_revision AND rejection.recorded_at <= NEW.recorded_at
      AND NEW.builder <> NEW.issuer AND NEW.builder <> node.accepted_by
      AND EXISTS (SELECT 1 FROM json_each(provision.response, '$.grants')
          WHERE json_extract(value, '$.id') = NEW.grant_id)
      AND NOT EXISTS (SELECT 1 FROM workflow_working_role_events
          WHERE task_id = NEW.task_id AND actor = NEW.builder AND lease_role IN (
              'https://tixology.dev/workflows/reviewed-build#ontology-reviewer',
              'https://tixology.dev/workflows/reviewed-build#technical-reviewer'))
)
BEGIN SELECT RAISE(ABORT, 'working rework binding requires the current rejected review and scoped replacement grant'); END;

CREATE TRIGGER workflow_working_rework_binding_no_update BEFORE UPDATE ON workflow_working_rework_bindings
BEGIN SELECT RAISE(ABORT, 'working rework bindings are immutable'); END;
CREATE TRIGGER workflow_working_rework_binding_no_delete BEFORE DELETE ON workflow_working_rework_bindings
BEGIN SELECT RAISE(ABORT, 'working rework bindings are immutable'); END;

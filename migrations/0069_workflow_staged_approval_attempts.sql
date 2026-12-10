-- The hosts run this migration in a write transaction. Defer foreign key
-- checks while the approval table is absent. Keep its name so existing merge
-- proofs continue to reference the same approval event and digest.
CREATE TABLE staged_approval_migration_copy AS
SELECT * FROM workflow_working_integration_authorizations;

PRAGMA defer_foreign_keys = ON;
DROP TABLE workflow_working_integration_authorizations;

CREATE TABLE workflow_working_integration_authorizations (
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    work_revision INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    artifact_event_id TEXT NOT NULL,
    ontology_event_id TEXT NOT NULL,
    technical_event_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES workflow_working_integration_authority(grant_id),
    authority_lineage TEXT NOT NULL CHECK (json_valid(authority_lineage) AND json_type(authority_lineage) = 'array'),
    request_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    approval_digest TEXT NOT NULL CHECK (length(approval_digest) = 64 AND approval_digest NOT GLOB '*[^0-9a-f]*'),
    receipt TEXT NOT NULL CHECK (json_valid(receipt) AND json_type(receipt) = 'object'),
    recorded_at INTEGER NOT NULL CHECK (recorded_at >= 0),
    PRIMARY KEY (task_id, artifact_event_id),
    UNIQUE (task_id, event_id, approval_digest),
    FOREIGN KEY (task_id, work_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (task_id, artifact_event_id) REFERENCES workflow_working_artifacts(task_id, event_id),
    FOREIGN KEY (task_id, ontology_event_id) REFERENCES workflow_working_reviews(task_id, event_id),
    FOREIGN KEY (task_id, technical_event_id) REFERENCES workflow_working_reviews(task_id, event_id)
);

-- Copy the prior operation keys, grant lineage, digests and receipt bytes.
INSERT INTO workflow_working_integration_authorizations
SELECT * FROM staged_approval_migration_copy;
DROP TABLE staged_approval_migration_copy;

CREATE TRIGGER workflow_working_integration_authorization_no_update
BEFORE UPDATE ON workflow_working_integration_authorizations
BEGIN SELECT RAISE(ABORT, 'working integration authorization is immutable'); END;

CREATE TRIGGER workflow_working_integration_authorization_no_delete
BEFORE DELETE ON workflow_working_integration_authorizations
BEGIN SELECT RAISE(ABORT, 'working integration authorization is immutable'); END;

-- Keep one approval per task until the workflow can replace an approval.
-- The replacement path must also select replay by request key and live
-- approval by artifact, and retire the prior approval and its lease.
CREATE TRIGGER workflow_working_integration_authorization_guard
BEFORE INSERT ON workflow_working_integration_authorizations
WHEN EXISTS (SELECT 1 FROM workflow_working_integration_authorizations WHERE task_id = NEW.task_id)
OR EXISTS (SELECT 1 FROM workflow_working_request_keys
    WHERE event_id = NEW.event_id OR (task_id = NEW.task_id AND actor = NEW.actor AND request_id = NEW.request_id))
OR EXISTS (SELECT 1 FROM workflow_transition_receipts WHERE task_id = NEW.task_id AND
    (event_id = NEW.event_id OR (actor = NEW.actor AND idempotency_key = NEW.request_id)))
OR NOT EXISTS (
    SELECT 1
    FROM task_workflow_pins pin
    JOIN nodes node ON node.id = pin.task_id AND node.task_open = 1
    JOIN task_work_state work ON work.task_id = pin.task_id
        AND work.effective_revision = NEW.work_revision AND work.pending_revision IS NULL
    JOIN workflow_working_artifacts artifact ON artifact.task_id = pin.task_id
        AND artifact.event_id = NEW.artifact_event_id AND artifact.work_revision = NEW.work_revision
    JOIN workflow_transition_receipts intake ON intake.task_id = pin.task_id
        AND intake.digest = pin.digest AND intake.work_revision = NEW.work_revision
        AND intake.transition = 'https://tixology.dev/workflows/reviewed-build#accept-phase-transition'
    JOIN workflow_working_role_events dispatch ON dispatch.task_id = pin.task_id
        AND dispatch.artifact_event_id = artifact.event_id
        AND dispatch.transition = 'https://tixology.dev/workflows/reviewed-build#dispatch-artifact-transition'
    JOIN workflow_working_role_events decision ON decision.task_id = pin.task_id
        AND decision.event_id = NEW.technical_event_id
        AND decision.transition = 'https://tixology.dev/workflows/reviewed-build#approve-technical-transition'
        AND decision.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events WHERE task_id = NEW.task_id)
        AND decision.artifact_event_id = artifact.event_id AND decision.recorded_at <= NEW.recorded_at
    JOIN workflow_working_reviews technical ON technical.task_id = pin.task_id
        AND technical.event_id = decision.event_id AND technical.ontology_event_id = NEW.ontology_event_id
    JOIN workflow_working_reviews ontology ON ontology.task_id = pin.task_id
        AND ontology.event_id = technical.ontology_event_id AND ontology.artifact_event_id = artifact.event_id
    JOIN workflow_working_integration_authority designation ON designation.task_id = pin.task_id
        AND designation.grant_id = NEW.grant_id AND designation.kind = 'maintainer'
        AND designation.recorded_at <= NEW.recorded_at
    JOIN grants grant ON grant.id = NEW.grant_id AND grant.recipient = NEW.actor
        AND grant.tree = 'task' AND grant.branch = node.path AND grant.actions IN (32,33)
        AND grant.delegable = 0 AND grant.parent_id IS NOT NULL AND grant.revoked_at IS NULL AND (grant.expires_at IS NULL OR NEW.recorded_at / 1000000 < grant.expires_at)
    WHERE pin.task_id = NEW.task_id
      AND pin.digest = 'e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91'
      AND pin.state = 'https://tixology.dev/workflows/reviewed-build#ready-to-push'
      AND NEW.actor NOT IN (artifact.actor, ontology.actor, technical.actor, pin.enrollment_issuer,
                            node.accepted_by, intake.actor, dispatch.actor)
      AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases built
          WHERE built.task_id = NEW.task_id AND built.holder = NEW.actor
            AND built.role = 'https://tixology.dev/workflows/reviewed-build#builder')
      AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = NEW.actor)
      AND json_extract(NEW.authority_lineage, '$[0].id') = NEW.grant_id
      AND json_extract(NEW.authority_lineage, '$[0].recipient') = NEW.actor
      AND json_extract(NEW.receipt, '$.approval_digest') = NEW.approval_digest
      AND json_extract(NEW.receipt, '$.artifact_event_id') = NEW.artifact_event_id
      AND json_extract(NEW.receipt, '$.ontology_event_id') = NEW.ontology_event_id
      AND json_extract(NEW.receipt, '$.technical_event_id') = NEW.technical_event_id
      AND json_extract(NEW.receipt, '$.work_revision') = NEW.work_revision
      AND json_extract(NEW.receipt, '$.event_id') = NEW.event_id
      AND json_extract(NEW.receipt, '$.actor') = NEW.actor
      AND json_extract(NEW.receipt, '$.grant_id') = NEW.grant_id
      AND json_extract(NEW.receipt, '$.integration_target.provider') = 'github'
      AND json_extract(NEW.receipt, '$.integration_target.host') = 'github.com'
      AND json_extract(NEW.receipt, '$.artifact_sha256') = artifact.sha256
      AND json_extract(NEW.receipt, '$.pull_request.base') = artifact.base
      AND json_extract(NEW.receipt, '$.pull_request.head') = artifact.head
      AND json_extract(NEW.receipt, '$.pull_request.state') = 'open'
      AND json_extract(NEW.receipt, '$.integration_target.repository_id') = json_extract(NEW.receipt, '$.pull_request.base_repository_id')
      AND json_extract(NEW.receipt, '$.integration_target.repository_id') = json_extract(NEW.receipt, '$.pull_request.head_repository_id')
      AND json_extract(NEW.receipt, '$.integration_target.ref') = json_extract(NEW.receipt, '$.pull_request.target_ref')
)
BEGIN SELECT RAISE(ABORT, 'working integration authorization requires the current reviewed artifact and exact authority'); END;

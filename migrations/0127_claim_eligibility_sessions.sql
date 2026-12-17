CREATE TABLE claim_eligibility_sessions (
    session TEXT PRIMARY KEY,
    worker TEXT NOT NULL,
    issuer TEXT NOT NULL,
    branch TEXT NOT NULL,
    policy_revision INTEGER NOT NULL REFERENCES project_eligibility_policy_revisions(revision),
    capabilities TEXT NOT NULL CHECK (json_valid(capabilities) AND json_type(capabilities) = 'object'),
    expires_at INTEGER NOT NULL,
    issued_event TEXT NOT NULL UNIQUE,
    revoked_event TEXT UNIQUE,
    CHECK (session <> worker AND session <> issuer AND worker <> issuer)
) WITHOUT ROWID;

CREATE TABLE claim_eligibility_acquisitions (
    generation TEXT PRIMARY KEY REFERENCES task_claim_acquisitions(generation),
    session TEXT NOT NULL REFERENCES claim_eligibility_sessions(session)
) WITHOUT ROWID;

CREATE INDEX claim_eligibility_sessions_worker ON claim_eligibility_sessions(worker);
CREATE INDEX claim_eligibility_sessions_issuer ON claim_eligibility_sessions(issuer);

-- A stable identity may no longer vouch for leases signed by its session keys.
CREATE TRIGGER claim_eligibility_session_revoke
AFTER UPDATE OF revoked_event ON claim_eligibility_sessions
WHEN OLD.revoked_event IS NULL AND NEW.revoked_event IS NOT NULL
BEGIN
    DELETE FROM task_leases
    WHERE owner = NEW.session AND task_id IN (SELECT task_id FROM claim_eligibility_protected_tasks);
END;

CREATE VIEW claim_eligibility_mandatory_fields AS
SELECT field.key AS name
FROM (SELECT fields FROM project_eligibility_policy_revisions ORDER BY revision DESC LIMIT 1) policy,
     json_each(policy.fields) field
WHERE field.value ->> 'mode' = 'mandatory';

CREATE VIEW claim_eligibility_protected_tasks AS
SELECT node.id AS task_id
FROM nodes node
WHERE node.path GLOB '/task/*' AND EXISTS (
    SELECT 1 FROM json_each(node.document, '$.execution_requirements') requirement
    JOIN claim_eligibility_mandatory_fields field ON field.name = requirement.key
);

-- Historical workflow adapters cannot retain a protected lease until each
-- adapter can enforce the same session fence on every use and renewal.
CREATE TRIGGER claim_eligibility_fence_workflow_pin
BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (SELECT 1 FROM claim_eligibility_protected_tasks WHERE task_id = NEW.task_id)
BEGIN
    SELECT RAISE(ABORT, 'workflow does not support protected claim eligibility');
END;

CREATE TRIGGER claim_eligibility_fence_workflow_document
BEFORE UPDATE OF document ON nodes
WHEN EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = NEW.id)
  AND EXISTS (
    SELECT 1 FROM json_each(NEW.document, '$.execution_requirements') requirement
    JOIN claim_eligibility_mandatory_fields field ON field.name = requirement.key
  )
BEGIN
    SELECT RAISE(ABORT, 'workflow does not support protected claim eligibility');
END;

CREATE TRIGGER claim_eligibility_fence_workflow_policy
BEFORE INSERT ON project_eligibility_policy_revisions
WHEN EXISTS (
    SELECT 1 FROM task_workflow_pins pin JOIN nodes node ON node.id = pin.task_id
    CROSS JOIN json_each(node.document, '$.execution_requirements') requirement
    JOIN json_each(NEW.fields) field ON field.key = requirement.key AND field.value ->> 'mode' = 'mandatory'
)
BEGIN
    SELECT RAISE(ABORT, 'workflow does not support protected claim eligibility');
END;

-- Requirement changes cannot resurrect a prior generation.
CREATE TRIGGER claim_eligibility_recheck_document
AFTER UPDATE OF document ON nodes
WHEN json_extract(OLD.document, '$.execution_requirements')
       IS NOT json_extract(NEW.document, '$.execution_requirements')
  AND EXISTS (
    SELECT 1 FROM json_each(NEW.document, '$.execution_requirements') requirement
    JOIN claim_eligibility_mandatory_fields field ON field.name = requirement.key
  )
BEGIN
    DELETE FROM task_leases WHERE task_id = NEW.id;
END;

CREATE TRIGGER claim_eligibility_revoke_identity
AFTER INSERT ON revoked_keys
BEGIN
    DELETE FROM task_leases
    WHERE task_id IN (SELECT task_id FROM claim_eligibility_protected_tasks)
      AND owner IN (
          SELECT session FROM claim_eligibility_sessions
          WHERE worker = NEW.principal OR issuer = NEW.principal
      );
END;

CREATE TRIGGER claim_eligibility_revoke_issuer_authority
AFTER UPDATE OF revoked_at ON grants
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND OLD.parent_id IS NULL
BEGIN
    DELETE FROM task_leases
    WHERE task_id IN (SELECT task_id FROM claim_eligibility_protected_tasks)
      AND owner IN (SELECT session FROM claim_eligibility_sessions WHERE issuer = NEW.recipient);
END;

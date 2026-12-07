ALTER TABLE task_workflow_pins ADD COLUMN enrollment_issuer TEXT;

CREATE TRIGGER task_workflow_pins_no_issuer_change BEFORE UPDATE OF enrollment_issuer ON task_workflow_pins
WHEN OLD.enrollment_issuer IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'workflow enrollment issuer is immutable');
END;

CREATE TABLE workflow_enrollment_grants (
    grant_id TEXT NOT NULL PRIMARY KEY REFERENCES grants(id),
    task_id TEXT NOT NULL REFERENCES task_workflow_pins(task_id),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    work_revision INTEGER NOT NULL,
    scoped_grants TEXT NOT NULL
);

CREATE INDEX workflow_enrollment_task ON workflow_enrollment_grants(task_id, digest, work_revision);

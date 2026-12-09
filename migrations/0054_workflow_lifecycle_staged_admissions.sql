CREATE TABLE workflow_lifecycle_staged_admissions (
    digest TEXT NOT NULL PRIMARY KEY REFERENCES workflow_packages(digest),
    harness_revision TEXT NOT NULL,
    harness_sha256 TEXT NOT NULL,
    engine_revision TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL
);

CREATE TRIGGER workflow_lifecycle_staged_admissions_no_replace
BEFORE INSERT ON workflow_lifecycle_staged_admissions
WHEN EXISTS (SELECT 1 FROM workflow_lifecycle_staged_admissions WHERE digest = NEW.digest)
BEGIN
    SELECT RAISE(ABORT, 'staged lifecycle admissions are append-only');
END;

CREATE TRIGGER workflow_lifecycle_staged_admissions_no_update
BEFORE UPDATE ON workflow_lifecycle_staged_admissions
BEGIN
    SELECT RAISE(ABORT, 'staged lifecycle admissions are append-only');
END;

CREATE TRIGGER workflow_lifecycle_staged_admissions_no_delete
BEFORE DELETE ON workflow_lifecycle_staged_admissions
BEGIN
    SELECT RAISE(ABORT, 'staged lifecycle admissions are append-only');
END;

CREATE UNIQUE INDEX workflow_packages_identity
ON workflow_packages (workflow_id, version);

CREATE TABLE workflow_package_admissions (
    digest TEXT NOT NULL PRIMARY KEY REFERENCES workflow_packages(digest),
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL,
    recorded_at INTEGER NOT NULL
);

CREATE TRIGGER workflow_package_admissions_no_replace BEFORE INSERT ON workflow_package_admissions
WHEN EXISTS (SELECT 1 FROM workflow_package_admissions WHERE digest = NEW.digest)
BEGIN
    SELECT RAISE(ABORT, 'workflow package admissions are append-only');
END;

CREATE TRIGGER workflow_package_admissions_no_update BEFORE UPDATE ON workflow_package_admissions
BEGIN
    SELECT RAISE(ABORT, 'workflow package admissions are append-only');
END;

CREATE TRIGGER workflow_package_admissions_no_delete BEFORE DELETE ON workflow_package_admissions
BEGIN
    SELECT RAISE(ABORT, 'workflow package admissions are append-only');
END;

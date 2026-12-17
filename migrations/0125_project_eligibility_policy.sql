CREATE TABLE project_eligibility_policy_revisions (
    revision INTEGER PRIMARY KEY CHECK (revision BETWEEN 1 AND 9007199254740991),
    schema_version INTEGER NOT NULL CHECK (schema_version BETWEEN 1 AND 255),
    fields TEXT NOT NULL CHECK (json_valid(fields) AND json_type(fields) = 'object'),
    actor TEXT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    recorded_at INTEGER NOT NULL
);

CREATE TRIGGER project_eligibility_policy_no_update
BEFORE UPDATE ON project_eligibility_policy_revisions
BEGIN
    SELECT RAISE(ABORT, 'eligibility policy revisions are immutable');
END;

CREATE TRIGGER project_eligibility_policy_no_delete
BEFORE DELETE ON project_eligibility_policy_revisions
BEGIN
    SELECT RAISE(ABORT, 'eligibility policy revisions are immutable');
END;

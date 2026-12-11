CREATE TABLE workflow_managed_project (
    enrolled INTEGER PRIMARY KEY CHECK (enrolled = 1)
);

CREATE TRIGGER workflow_managed_project_no_delete
BEFORE DELETE ON workflow_managed_project
BEGIN
    SELECT RAISE(ABORT, 'managed workflow enrollment is immutable');
END;

CREATE TABLE workflow_activation_qualifications (
    workflow_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    report_sha256 TEXT NOT NULL CHECK (
        length(report_sha256) = 64 AND report_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    report TEXT NOT NULL CHECK (json_valid(report)),
    PRIMARY KEY (workflow_id, generation),
    FOREIGN KEY (workflow_id, generation) REFERENCES workflow_activations(workflow_id, generation)
);

CREATE TRIGGER workflow_activation_qualifications_guard
BEFORE INSERT ON workflow_activation_qualifications
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_activations activation
     WHERE activation.workflow_id = NEW.workflow_id AND activation.generation = NEW.generation
       AND activation.digest = json_extract(NEW.report, '$.package_digest')
)
BEGIN
    SELECT RAISE(ABORT, 'qualification must bind the activation package');
END;

CREATE TRIGGER workflow_activation_qualifications_no_update
BEFORE UPDATE ON workflow_activation_qualifications
BEGIN
    SELECT RAISE(ABORT, 'workflow activation qualifications are append-only');
END;

CREATE TRIGGER workflow_activation_qualifications_no_delete
BEFORE DELETE ON workflow_activation_qualifications
BEGIN
    SELECT RAISE(ABORT, 'workflow activation qualifications are append-only');
END;

CREATE TRIGGER workflow_activation_qualifications_no_replace
BEFORE INSERT ON workflow_activation_qualifications
WHEN EXISTS (
    SELECT 1 FROM workflow_activation_qualifications qualification
     WHERE qualification.workflow_id = NEW.workflow_id AND qualification.generation = NEW.generation
)
BEGIN
    SELECT RAISE(ABORT, 'workflow activation qualifications are append-only');
END;

-- Once a project is enrolled, legacy rows no longer authorize
-- insertion of new pins, even if a replacement host loses its build policy.
CREATE TRIGGER task_workflow_pins_managed_activation_guard
BEFORE INSERT ON task_workflow_pins
WHEN EXISTS (SELECT 1 FROM workflow_managed_project)
AND NOT EXISTS (
    SELECT 1 FROM workflow_activations activation
    JOIN workflow_activation_qualifications qualification USING (workflow_id, generation)
    WHERE activation.digest = NEW.digest AND activation.generation = (
        SELECT MAX(generation) FROM workflow_activations WHERE workflow_id = activation.workflow_id
    )
)
BEGIN
    SELECT RAISE(ABORT, 'workflow pin requires a qualified managed activation');
END;

CREATE TRIGGER workflow_pin_migrations_managed_activation_guard
BEFORE INSERT ON workflow_pin_migrations
WHEN EXISTS (SELECT 1 FROM workflow_managed_project)
AND NOT EXISTS (
    SELECT 1 FROM workflow_activations activation
    JOIN workflow_activation_qualifications qualification USING (workflow_id, generation)
    WHERE activation.workflow_id = NEW.workflow_id
      AND activation.generation = NEW.activation_generation AND activation.digest = NEW.new_digest
)
BEGIN
    SELECT RAISE(ABORT, 'workflow migration requires a qualified managed activation');
END;

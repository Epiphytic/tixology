CREATE TABLE workflow_packages (
    digest TEXT NOT NULL PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    version TEXT NOT NULL,
    turtle TEXT NOT NULL
);

CREATE TABLE task_workflow_pins (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id),
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    state TEXT NOT NULL
);

CREATE INDEX task_workflow_prior_claim ON task_claim_acquisitions(task_id);


CREATE TRIGGER workflow_packages_no_update BEFORE UPDATE ON workflow_packages
BEGIN
    SELECT RAISE(ABORT, 'workflow packages are immutable');
END;

CREATE TRIGGER workflow_packages_no_delete BEFORE DELETE ON workflow_packages
BEGIN
    SELECT RAISE(ABORT, 'workflow packages are immutable');
END;

CREATE TRIGGER task_workflow_pins_no_rebind BEFORE UPDATE OF task_id, digest ON task_workflow_pins
BEGIN
    SELECT RAISE(ABORT, 'workflow digest pins are immutable');
END;

CREATE TRIGGER task_workflow_pins_no_delete BEFORE DELETE ON task_workflow_pins
BEGIN
    SELECT RAISE(ABORT, 'workflow digest pins are immutable');
END;

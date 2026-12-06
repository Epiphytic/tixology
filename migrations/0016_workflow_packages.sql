CREATE TABLE workflow_packages (
    digest TEXT NOT NULL PRIMARY KEY,
    workflow_id TEXT NOT NULL,
    version TEXT NOT NULL,
    turtle TEXT NOT NULL
);

CREATE TABLE task_workflow_pins (
    task_id TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    digest TEXT NOT NULL REFERENCES workflow_packages(digest),
    state TEXT NOT NULL
);

CREATE INDEX task_workflow_prior_claim ON task_claim_acquisitions(task_id);

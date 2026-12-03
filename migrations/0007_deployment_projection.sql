CREATE TABLE deployment_projection (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    version INTEGER NOT NULL,
    ledger TEXT NOT NULL,
    revision TEXT NOT NULL
);

ALTER TABLE grants ADD COLUMN deployment_depth INTEGER CHECK (deployment_depth BETWEEN 1 AND 32);

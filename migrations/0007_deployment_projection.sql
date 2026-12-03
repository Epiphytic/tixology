CREATE TABLE deployment_projection (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    version INTEGER NOT NULL
);

ALTER TABLE grants ADD COLUMN deployment INTEGER NOT NULL DEFAULT 0 CHECK (deployment IN (0, 1));

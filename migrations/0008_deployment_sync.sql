CREATE TABLE deployment_sync (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    cursor INTEGER NOT NULL,
    version INTEGER NOT NULL,
    ledger TEXT NOT NULL,
    revision TEXT NOT NULL
);

CREATE TABLE deployment_sync_keys (
    principal TEXT PRIMARY KEY NOT NULL
);

CREATE TABLE task_secret_authoring_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    policy TEXT NOT NULL CHECK (json_valid(policy))
);

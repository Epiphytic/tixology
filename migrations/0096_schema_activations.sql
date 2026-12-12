CREATE TABLE schema_activations (
    branch TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation>0),
    actor TEXT NOT NULL,
    id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    pin TEXT,
    PRIMARY KEY (branch,generation),
    UNIQUE (actor,id)
) STRICT, WITHOUT ROWID;
CREATE TABLE schema_heads (
    branch TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    FOREIGN KEY (branch,generation) REFERENCES schema_activations(branch,generation)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER schema_activations_no_update BEFORE UPDATE ON schema_activations
BEGIN
    SELECT RAISE(ABORT, 'immutable schema activation');
END;
CREATE TRIGGER schema_activations_no_delete BEFORE DELETE ON schema_activations
BEGIN
    SELECT RAISE(ABORT, 'immutable schema activation');
END;

-- Each project has its own database. Bind records to a source within one branch.
CREATE TABLE import_graphs (
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    document TEXT NOT NULL,
    updated_at INTEGER,
    PRIMARY KEY (destination, source)
) STRICT;

CREATE TABLE import_tasks (
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    external_id TEXT NOT NULL,
    task_id TEXT NOT NULL UNIQUE REFERENCES nodes(id),
    source_time INTEGER,
    local_time INTEGER,
    native_completed INTEGER NOT NULL DEFAULT 0 CHECK (native_completed IN (0, 1)),
    baseline TEXT NOT NULL,
    dependencies TEXT,
    PRIMARY KEY (destination, source, external_id)
) STRICT;

-- Distinguish a native edge from an edge materialized solely by an import.
ALTER TABLE edges ADD COLUMN native INTEGER NOT NULL DEFAULT 1 CHECK (native IN (0, 1));

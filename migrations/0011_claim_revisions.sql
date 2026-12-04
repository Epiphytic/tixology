ALTER TABLE task_leases ADD COLUMN generation TEXT;
ALTER TABLE task_leases ADD COLUMN claim_grant_id TEXT;
ALTER TABLE task_leases ADD COLUMN claim_lineage TEXT;
UPDATE task_leases SET generation = lower(hex(randomblob(32)));

CREATE TABLE task_claim_acquisitions (
    generation TEXT PRIMARY KEY NOT NULL,
    task_id TEXT NOT NULL REFERENCES nodes(id),
    owner TEXT NOT NULL,
    previous_owner TEXT,
    previous_assignee TEXT,
    assignee TEXT,
    claim_grant_id TEXT,
    claim_lineage TEXT,
    acquired_at INTEGER NOT NULL,
    acquired_revision INTEGER,
    forced INTEGER NOT NULL CHECK (forced IN (0,1))
);
INSERT INTO task_claim_acquisitions
    (generation, task_id, owner, acquired_at, forced)
SELECT generation, task_id, owner, claimed_at, 0 FROM task_leases;

CREATE TABLE task_work_revisions (
    task_id TEXT NOT NULL REFERENCES nodes(id),
    revision INTEGER NOT NULL,
    author TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    content TEXT NOT NULL,
    proposal_generation TEXT REFERENCES task_claim_acquisitions(generation),
    proposal_write_grant_id TEXT,
    proposal_ancestor_grant_id TEXT,
    PRIMARY KEY (task_id, revision)
);

CREATE TABLE task_work_state (
    task_id TEXT PRIMARY KEY REFERENCES nodes(id),
    effective_revision INTEGER NOT NULL,
    pending_revision INTEGER,
    FOREIGN KEY (task_id, effective_revision) REFERENCES task_work_revisions(task_id, revision),
    FOREIGN KEY (task_id, pending_revision) REFERENCES task_work_revisions(task_id, revision)
);

CREATE TABLE task_revision_context (
    task_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    kind TEXT NOT NULL,
    item_id TEXT NOT NULL,
    path TEXT NOT NULL,
    content TEXT NOT NULL,
    PRIMARY KEY (task_id, revision, kind, item_id),
    FOREIGN KEY (task_id, revision) REFERENCES task_work_revisions(task_id, revision)
);

CREATE TABLE task_revision_completions (
    task_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    generation TEXT NOT NULL REFERENCES task_claim_acquisitions(generation),
    owner TEXT NOT NULL,
    completed_at INTEGER NOT NULL,
    PRIMARY KEY (task_id, revision),
    FOREIGN KEY (task_id, revision) REFERENCES task_work_revisions(task_id, revision)
);

ALTER TABLE task_turn_updates ADD COLUMN kind TEXT NOT NULL DEFAULT 'turn_update';

-- Preserve ancestry across deployment grants projected as independent project roots.
CREATE TABLE projected_grant_parents (
    grant_id TEXT PRIMARY KEY NOT NULL,
    parent_id TEXT NOT NULL
);

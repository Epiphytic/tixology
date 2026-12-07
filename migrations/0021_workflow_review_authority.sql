CREATE TABLE workflow_review_authority (
    grant_id TEXT NOT NULL PRIMARY KEY REFERENCES grants(id),
    stage TEXT NOT NULL CHECK (stage IN ('ontology', 'technical')),
    designated_by TEXT NOT NULL,
    designated_at INTEGER NOT NULL
);

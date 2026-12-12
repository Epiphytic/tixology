CREATE TABLE rdf_proposal_schema (
    proposal_id TEXT PRIMARY KEY REFERENCES rdf_proposal_revisions(proposal_id) ON DELETE CASCADE,
    progress TEXT NOT NULL
) STRICT, WITHOUT ROWID;

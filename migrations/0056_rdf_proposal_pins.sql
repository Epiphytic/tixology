CREATE TABLE proposal_expiry_watch AS SELECT proposal_id FROM proposal_watch_dirty;
DROP TABLE proposal_watch_dirty;
ALTER TABLE proposals RENAME TO proposals_before_expiry;
DROP INDEX proposals_recent;
DROP INDEX proposals_pending;
DROP TRIGGER proposal_outcome_immutable;

CREATE TABLE proposals (
    id TEXT NOT NULL PRIMARY KEY,
    proposer TEXT NOT NULL,
    proposed_at INTEGER NOT NULL,
    change TEXT NOT NULL,
    scopes TEXT NOT NULL,
    before_change TEXT NOT NULL,
    outcome TEXT NOT NULL DEFAULT 'pending'
        CHECK (outcome IN ('pending','approved','rejected','stale','ineligible','expired')),
    reviewer TEXT,
    reviewed_at INTEGER,
    resulting_revisions TEXT,
    expires_at INTEGER,
    CHECK ((outcome IN ('pending','expired')) = (reviewer IS NULL)),
    CHECK ((outcome = 'pending') = (reviewed_at IS NULL))
);
INSERT INTO proposals
    SELECT id,proposer,proposed_at,change,scopes,before_change,outcome,reviewer,
           reviewed_at,resulting_revisions,NULL
      FROM proposals_before_expiry;
DROP TABLE proposals_before_expiry;

CREATE INDEX proposals_recent ON proposals(proposed_at DESC, id DESC);
CREATE INDEX proposals_pending ON proposals(proposed_at DESC, id DESC)
    WHERE outcome = 'pending';
CREATE INDEX proposals_expiry ON proposals(expires_at,id)
    WHERE outcome = 'pending' AND expires_at IS NOT NULL;
CREATE TRIGGER proposal_outcome_immutable BEFORE UPDATE ON proposals
WHEN old.outcome != 'pending'
BEGIN
    SELECT RAISE(ABORT, 'proposal outcome is immutable');
END;

CREATE TABLE proposal_watch_dirty (
    proposal_id TEXT NOT NULL PRIMARY KEY REFERENCES proposals(id)
);
INSERT INTO proposal_watch_dirty SELECT proposal_id FROM proposal_expiry_watch;
DROP TABLE proposal_expiry_watch;

CREATE TABLE rdf_proposal_revisions (
    proposal_id TEXT PRIMARY KEY NOT NULL REFERENCES proposals(id),
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    base_version INTEGER NOT NULL,
    before_revision TEXT REFERENCES rdf_index_revisions(id),
    after_revision TEXT NOT NULL UNIQUE REFERENCES rdf_index_revisions(id),
    manifest TEXT NOT NULL,
    references_by_id TEXT NOT NULL,
    links TEXT NOT NULL,
    bytes INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX rdf_proposal_before_revision ON rdf_proposal_revisions(before_revision);

CREATE TRIGGER rdf_proposal_revision_immutable BEFORE UPDATE ON rdf_proposal_revisions
BEGIN
    SELECT RAISE(ABORT, 'RDF proposal revision is immutable');
END;

CREATE TRIGGER rdf_proposal_pin_release AFTER UPDATE OF outcome ON proposals
WHEN NEW.outcome != 'pending'
BEGIN
    UPDATE rdf_index_revisions SET retired=1,stage_gc=1
        WHERE id=(SELECT after_revision FROM rdf_proposal_revisions WHERE proposal_id=NEW.id)
          AND version IS NULL;
    UPDATE rdf_index_revisions SET stage_gc=1 WHERE retired=1
        AND id=(SELECT before_revision FROM rdf_proposal_revisions WHERE proposal_id=NEW.id);
    DELETE FROM rdf_proposal_revisions WHERE proposal_id=NEW.id;
END;

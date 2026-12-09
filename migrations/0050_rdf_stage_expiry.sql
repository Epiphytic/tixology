UPDATE rdf_stages SET expires_at=min(expires_at,unixepoch()+86400)
    WHERE version IS NULL;
DROP INDEX rdf_stages_expiry;
CREATE INDEX rdf_stages_expiry ON rdf_stages(expires_at,id);
ALTER TABLE rdf_index_revisions ADD COLUMN stage_gc INTEGER NOT NULL DEFAULT 0
    CHECK(stage_gc IN (0,1));
CREATE INDEX rdf_index_stage_gc ON rdf_index_revisions(id) WHERE retired=1 AND stage_gc=1;

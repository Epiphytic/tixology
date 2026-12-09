ALTER TABLE rdf_stages ADD COLUMN mode TEXT NOT NULL DEFAULT 'publish'
    CHECK (mode IN ('publish', 'proposal'));
ALTER TABLE rdf_stages ADD COLUMN operation TEXT;
CREATE INDEX rdf_stages_open_transfer
    ON rdf_stages(owner, intent, mode, expected_version)
    WHERE automatic=1 AND version IS NULL;
CREATE INDEX rdf_stages_named_transfer
    ON rdf_stages(owner, destination, source, mode, operation)
    WHERE operation IS NOT NULL;

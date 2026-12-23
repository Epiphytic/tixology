-- Legacy cross-project links have no complete source-side inventory.
CREATE TABLE artifact_legacy_holds (
    artifact TEXT PRIMARY KEY NOT NULL
) STRICT;
INSERT INTO artifact_legacy_holds
SELECT u.id FROM workspace_uploads u JOIN build_evidence e ON e.id=u.id
WHERE u.state='published' AND e.kind!='ci_log';

CREATE TABLE artifact_source_holds (
    artifact TEXT NOT NULL,
    destination TEXT NOT NULL,
    key TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'reserved'
      CHECK (state IN ('reserved','confirmed','released')),
    PRIMARY KEY (artifact,destination,key)
) STRICT;
CREATE INDEX artifact_source_holds_active ON artifact_source_holds(artifact)
WHERE state!='released';

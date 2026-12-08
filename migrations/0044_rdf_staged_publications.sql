ALTER TABLE import_graphs ADD COLUMN staged INTEGER NOT NULL DEFAULT 0 CHECK (staged IN (0,1));

CREATE TABLE rdf_stages (
    id TEXT PRIMARY KEY NOT NULL,
    owner TEXT NOT NULL,
    intent TEXT NOT NULL,
    automatic INTEGER NOT NULL CHECK (automatic IN (0,1)),
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    expected_version INTEGER NOT NULL CHECK (expected_version >= 0),
    manifest TEXT NOT NULL,
    policy TEXT NOT NULL,
    updated_at INTEGER,
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    expires_at INTEGER NOT NULL,
    version INTEGER,
    result TEXT,
    CHECK ((version IS NULL) = (result IS NULL))
) STRICT;
CREATE INDEX rdf_stages_expiry ON rdf_stages(expires_at);
CREATE INDEX rdf_stages_current_replay ON rdf_stages(owner,intent,version)
    WHERE automatic=1 AND version IS NOT NULL;
CREATE TABLE rdf_stage_parts (
    stage_id TEXT NOT NULL REFERENCES rdf_stages(id) ON DELETE CASCADE,
    part INTEGER NOT NULL CHECK (part >= 0),
    turtle TEXT NOT NULL,
    PRIMARY KEY (stage_id, part)
) STRICT, WITHOUT ROWID;
CREATE TABLE rdf_publications (
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    parts INTEGER NOT NULL CHECK (parts >= 0),
    links TEXT NOT NULL,
    published_at INTEGER NOT NULL,
    superseded_at INTEGER,
    PRIMARY KEY (destination, source, version)
) STRICT, WITHOUT ROWID;
CREATE TABLE rdf_publication_parts (
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    version INTEGER NOT NULL,
    part INTEGER NOT NULL CHECK (part >= 0),
    turtle TEXT NOT NULL,
    FOREIGN KEY (destination, source, version) REFERENCES rdf_publications(destination, source, version) ON DELETE CASCADE,
    PRIMARY KEY (destination, source, version, part)
) STRICT, WITHOUT ROWID;


CREATE INDEX rdf_publication_superseded ON rdf_publications(superseded_at)
    WHERE superseded_at IS NOT NULL;
CREATE INDEX rdf_publication_pins ON task_revision_context(
    json_extract(content,'$.destination'), json_extract(content,'$.source'), json_extract(content,'$.version')
) WHERE kind='project_ontologies' AND json_extract(content,'$.delivery.protocol')='rdf-stage-v1';

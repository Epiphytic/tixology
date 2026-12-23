CREATE TABLE artifact_links (
    node TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    id TEXT NOT NULL,
    source_project TEXT NOT NULL,
    artifact TEXT NOT NULL,
    relation TEXT NOT NULL CHECK (relation IN ('references','cites','tracked-as','related-to')),
    owner TEXT NOT NULL,
    node_version INTEGER NOT NULL,
    work_revision INTEGER CHECK (work_revision > 0),
    detached INTEGER NOT NULL DEFAULT 0 CHECK (detached IN (0,1)),
    PRIMARY KEY (node,id)
) STRICT;

CREATE INDEX artifact_links_reverse ON artifact_links(source_project,artifact,node,id)
    WHERE detached=0;

CREATE TABLE graph_artifact_links (
    id TEXT PRIMARY KEY NOT NULL,
    destination TEXT NOT NULL,
    graph_source TEXT NOT NULL,
    graph_version INTEGER NOT NULL CHECK (graph_version>0),
    source_project TEXT NOT NULL,
    artifact TEXT NOT NULL,
    relation TEXT NOT NULL CHECK (relation IN ('references','cites','tracked-as','related-to')),
    owner TEXT NOT NULL,
    detached INTEGER NOT NULL DEFAULT 0 CHECK (detached IN (0,1))
) STRICT;
CREATE INDEX graph_artifact_links_reverse ON graph_artifact_links(source_project,artifact,id)
    WHERE detached=0;
CREATE INDEX graph_artifact_links_revision ON graph_artifact_links(destination,graph_source,graph_version);

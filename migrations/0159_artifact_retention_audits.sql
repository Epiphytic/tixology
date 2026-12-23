CREATE TABLE artifact_retention_audit_epoch (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),revision INTEGER NOT NULL
) STRICT;
INSERT INTO artifact_retention_audit_epoch VALUES (1,0);
CREATE TABLE artifact_retention_notices (
    artifact TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,noticed_at INTEGER NOT NULL
) STRICT;
CREATE TABLE artifact_retention_audits (
    event TEXT PRIMARY KEY,artifact TEXT NOT NULL,checked_at INTEGER NOT NULL,
    actor TEXT NOT NULL,decision TEXT NOT NULL CHECK(json_valid(decision))
) STRICT;

-- Local source mutations use the empty project key. Destination mutations
-- record the link's actual source project, including a project named conversations.
CREATE TABLE artifact_retention_reference_epochs (
    source_project TEXT NOT NULL, artifact TEXT NOT NULL, revision INTEGER NOT NULL,
    PRIMARY KEY(source_project,artifact)
) STRICT;
CREATE TRIGGER artifact_retention_epoch_policy_insert AFTER INSERT ON artifact_retention_policy
BEGIN
    UPDATE artifact_retention_audit_epoch SET revision=revision+1 WHERE singleton=1;
    DELETE FROM artifact_retention_notices;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_usage_insert AFTER INSERT ON artifact_retention_usage
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_overrides_insert AFTER INSERT ON artifact_retention_overrides
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_workspace_artifacts_insert AFTER INSERT ON workspace_artifacts
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.id,1 WHERE NEW.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.id);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',coalesce(NEW.transcript_source,CASE WHEN json_valid(NEW.media_options) THEN json_extract(NEW.media_options,'$.source_id') END),1 WHERE coalesce(NEW.transcript_source,CASE WHEN json_valid(NEW.media_options) THEN json_extract(NEW.media_options,'$.source_id') END) IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=coalesce(NEW.transcript_source,CASE WHEN json_valid(NEW.media_options) THEN json_extract(NEW.media_options,'$.source_id') END);
END;
CREATE TRIGGER artifact_retention_epoch_workspace_uploads_insert AFTER INSERT ON workspace_uploads
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.id,1 WHERE NEW.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.id);
END;
CREATE TRIGGER artifact_retention_epoch_build_evidence_insert AFTER INSERT ON build_evidence
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.id,1 WHERE NEW.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.id);
END;
CREATE TRIGGER artifact_retention_epoch_build_evidence_pins_insert AFTER INSERT ON build_evidence_pins
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.evidence_id,1 WHERE NEW.evidence_id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.evidence_id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.evidence_id);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_source_holds_insert AFTER INSERT ON artifact_source_holds
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_links_insert AFTER INSERT ON artifact_links
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_graph_artifact_links_insert AFTER INSERT ON graph_artifact_links
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_link_preparations_insert AFTER INSERT ON artifact_link_preparations
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_link_outbox_insert AFTER INSERT ON artifact_link_outbox
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_reference_ticket_completion_insert AFTER INSERT ON artifact_reference_ticket_completion
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM artifact_links WHERE node=NEW.id AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_rdf_index_revisions_insert AFTER INSERT ON rdf_index_revisions
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=NEW.destination AND graph_source=NEW.source AND graph_version=NEW.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_import_graphs_insert AFTER INSERT ON import_graphs
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=NEW.destination AND graph_source=NEW.source AND graph_version=NEW.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_rdf_publications_insert AFTER INSERT ON rdf_publications
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=NEW.destination AND graph_source=NEW.source AND graph_version=NEW.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_policy_update AFTER UPDATE ON artifact_retention_policy
BEGIN
    UPDATE artifact_retention_audit_epoch SET revision=revision+1 WHERE singleton=1;
    DELETE FROM artifact_retention_notices;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_usage_update AFTER UPDATE ON artifact_retention_usage
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_overrides_update AFTER UPDATE ON artifact_retention_overrides
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_workspace_artifacts_update AFTER UPDATE ON workspace_artifacts
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.id,1 WHERE OLD.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.id);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',coalesce(OLD.transcript_source,CASE WHEN json_valid(OLD.media_options) THEN json_extract(OLD.media_options,'$.source_id') END),1 WHERE coalesce(OLD.transcript_source,CASE WHEN json_valid(OLD.media_options) THEN json_extract(OLD.media_options,'$.source_id') END) IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=coalesce(OLD.transcript_source,CASE WHEN json_valid(OLD.media_options) THEN json_extract(OLD.media_options,'$.source_id') END);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.id,1 WHERE NEW.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.id);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',coalesce(NEW.transcript_source,CASE WHEN json_valid(NEW.media_options) THEN json_extract(NEW.media_options,'$.source_id') END),1 WHERE coalesce(NEW.transcript_source,CASE WHEN json_valid(NEW.media_options) THEN json_extract(NEW.media_options,'$.source_id') END) IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=coalesce(NEW.transcript_source,CASE WHEN json_valid(NEW.media_options) THEN json_extract(NEW.media_options,'$.source_id') END);
END;
CREATE TRIGGER artifact_retention_epoch_workspace_uploads_update AFTER UPDATE ON workspace_uploads
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.id,1 WHERE OLD.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.id);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.id,1 WHERE NEW.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.id);
END;
CREATE TRIGGER artifact_retention_epoch_build_evidence_update AFTER UPDATE ON build_evidence
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.id,1 WHERE OLD.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.id);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.id,1 WHERE NEW.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.id);
END;
CREATE TRIGGER artifact_retention_epoch_build_evidence_pins_update AFTER UPDATE ON build_evidence_pins
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.evidence_id,1 WHERE OLD.evidence_id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.evidence_id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.evidence_id);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.evidence_id,1 WHERE NEW.evidence_id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.evidence_id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.evidence_id);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_source_holds_update AFTER UPDATE ON artifact_source_holds
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_links_update AFTER UPDATE ON artifact_links
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_graph_artifact_links_update AFTER UPDATE ON graph_artifact_links
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_link_preparations_update AFTER UPDATE ON artifact_link_preparations
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_link_outbox_update AFTER UPDATE ON artifact_link_outbox
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT NEW.source_project,NEW.artifact,1 WHERE NEW.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_reference_ticket_completion_update AFTER UPDATE ON artifact_reference_ticket_completion
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM artifact_links WHERE node=OLD.id AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM artifact_links WHERE node=NEW.id AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_rdf_index_revisions_update AFTER UPDATE ON rdf_index_revisions
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=OLD.destination AND graph_source=OLD.source AND graph_version=OLD.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=NEW.destination AND graph_source=NEW.source AND graph_version=NEW.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_import_graphs_update AFTER UPDATE ON import_graphs
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=OLD.destination AND graph_source=OLD.source AND graph_version=OLD.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=NEW.destination AND graph_source=NEW.source AND graph_version=NEW.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_rdf_publications_update AFTER UPDATE ON rdf_publications
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=OLD.destination AND graph_source=OLD.source AND graph_version=OLD.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=NEW.destination AND graph_source=NEW.source AND graph_version=NEW.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_policy_delete AFTER DELETE ON artifact_retention_policy
BEGIN
    UPDATE artifact_retention_audit_epoch SET revision=revision+1 WHERE singleton=1;
    DELETE FROM artifact_retention_notices;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_usage_delete AFTER DELETE ON artifact_retention_usage
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_overrides_delete AFTER DELETE ON artifact_retention_overrides
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_workspace_artifacts_delete AFTER DELETE ON workspace_artifacts
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.id,1 WHERE OLD.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.id);
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',coalesce(OLD.transcript_source,CASE WHEN json_valid(OLD.media_options) THEN json_extract(OLD.media_options,'$.source_id') END),1 WHERE coalesce(OLD.transcript_source,CASE WHEN json_valid(OLD.media_options) THEN json_extract(OLD.media_options,'$.source_id') END) IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=coalesce(OLD.transcript_source,CASE WHEN json_valid(OLD.media_options) THEN json_extract(OLD.media_options,'$.source_id') END);
END;
CREATE TRIGGER artifact_retention_epoch_workspace_uploads_delete AFTER DELETE ON workspace_uploads
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.id,1 WHERE OLD.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.id);
END;
CREATE TRIGGER artifact_retention_epoch_build_evidence_delete AFTER DELETE ON build_evidence
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.id,1 WHERE OLD.id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.id);
END;
CREATE TRIGGER artifact_retention_epoch_build_evidence_pins_delete AFTER DELETE ON build_evidence_pins
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.evidence_id,1 WHERE OLD.evidence_id IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.evidence_id OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.evidence_id);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_source_holds_delete AFTER DELETE ON artifact_source_holds
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT '',OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_links_delete AFTER DELETE ON artifact_links
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_graph_artifact_links_delete AFTER DELETE ON graph_artifact_links
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_link_preparations_delete AFTER DELETE ON artifact_link_preparations
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_link_outbox_delete AFTER DELETE ON artifact_link_outbox
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT OLD.source_project,OLD.artifact,1 WHERE OLD.artifact IS NOT NULL
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_reference_ticket_completion_delete AFTER DELETE ON artifact_reference_ticket_completion
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM artifact_links WHERE node=OLD.id AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_rdf_index_revisions_delete AFTER DELETE ON rdf_index_revisions
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=OLD.destination AND graph_source=OLD.source AND graph_version=OLD.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_import_graphs_delete AFTER DELETE ON import_graphs
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=OLD.destination AND graph_source=OLD.source AND graph_version=OLD.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_rdf_publications_delete AFTER DELETE ON rdf_publications
BEGIN
    INSERT INTO artifact_retention_reference_epochs(source_project,artifact,revision)
    SELECT DISTINCT source_project,artifact,1 FROM graph_artifact_links WHERE destination=OLD.destination AND graph_source=OLD.source AND graph_version=OLD.version AND detached=0
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
END;
CREATE TRIGGER artifact_retention_epoch_artifact_legacy_holds_insert AFTER INSERT ON artifact_legacy_holds
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',NEW.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_legacy_holds_update AFTER UPDATE ON artifact_legacy_holds
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',OLD.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
    INSERT INTO artifact_retention_reference_epochs VALUES ('',NEW.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_legacy_holds_delete AFTER DELETE ON artifact_legacy_holds
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',OLD.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_legacy_inventory_insert AFTER INSERT ON artifact_retention_legacy_inventory
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',NEW.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_legacy_inventory_update AFTER UPDATE ON artifact_retention_legacy_inventory
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',OLD.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
    INSERT INTO artifact_retention_reference_epochs VALUES ('',NEW.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=NEW.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=NEW.artifact);
END;
CREATE TRIGGER artifact_retention_epoch_artifact_retention_legacy_inventory_delete AFTER DELETE ON artifact_retention_legacy_inventory
BEGIN
    INSERT INTO artifact_retention_reference_epochs VALUES ('',OLD.artifact,1)
    ON CONFLICT(source_project,artifact) DO UPDATE SET revision=revision+1;
    DELETE FROM artifact_retention_notices WHERE artifact=OLD.artifact OR artifact IN (
        SELECT coalesce(transcript_source, CASE WHEN json_valid(media_options)
            THEN json_extract(media_options,'$.source_id') END)
        FROM workspace_artifacts WHERE id=OLD.artifact);
END;

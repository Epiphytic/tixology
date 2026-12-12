CREATE TABLE workflow_working_artifact_parts (
    task_id TEXT NOT NULL,
    start_event_id TEXT NOT NULL,
    part INTEGER NOT NULL CHECK (part BETWEEN 0 AND 31),
    scope_digest TEXT NOT NULL CHECK (length(scope_digest) = 64),
    data TEXT NOT NULL CHECK (length(data) BETWEEN 2 AND 32768 AND length(data) % 2 = 0 AND data NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY (task_id, start_event_id, part),
    FOREIGN KEY (task_id, start_event_id) REFERENCES workflow_working_role_events(task_id, event_id)
);

CREATE TABLE workflow_working_artifact_attachments (
    task_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    start_event_id TEXT NOT NULL,
    PRIMARY KEY (task_id, event_id),
    UNIQUE (task_id, start_event_id),
    FOREIGN KEY (task_id, event_id) REFERENCES workflow_working_artifacts(task_id, event_id)
);

CREATE TRIGGER workflow_working_artifact_part_guard
BEFORE INSERT ON workflow_working_artifact_parts
WHEN EXISTS (
    SELECT 1 FROM workflow_working_artifact_attachments
    WHERE task_id = NEW.task_id AND start_event_id = NEW.start_event_id
) OR EXISTS (
    SELECT 1 FROM workflow_working_artifact_parts
    WHERE task_id = NEW.task_id AND start_event_id = NEW.start_event_id AND scope_digest <> NEW.scope_digest
) OR length(NEW.data) + COALESCE((
    SELECT SUM(length(data)) FROM workflow_working_artifact_parts WHERE task_id = NEW.task_id
), 0) > 2097152
BEGIN SELECT RAISE(ABORT, 'workflow artifact parts exceed storage or conflict with the upload'); END;

CREATE TRIGGER workflow_working_artifact_part_no_update
BEFORE UPDATE ON workflow_working_artifact_parts
BEGIN SELECT RAISE(ABORT, 'workflow artifact parts are immutable'); END;

CREATE TRIGGER workflow_working_artifact_part_sealed_no_delete
BEFORE DELETE ON workflow_working_artifact_parts
WHEN EXISTS (
    SELECT 1 FROM workflow_working_artifact_attachments
    WHERE task_id = OLD.task_id AND start_event_id = OLD.start_event_id
)
BEGIN SELECT RAISE(ABORT, 'sealed workflow artifact parts are immutable'); END;

CREATE TRIGGER workflow_working_artifact_attachment_guard
BEFORE INSERT ON workflow_working_artifact_attachments
WHEN NOT EXISTS (
    SELECT 1 FROM workflow_working_artifacts artifact
    JOIN workflow_working_artifact_parts part ON part.task_id = artifact.task_id
      AND part.start_event_id = artifact.start_event_id
    WHERE artifact.task_id = NEW.task_id AND artifact.event_id = NEW.event_id
      AND artifact.start_event_id = NEW.start_event_id
      AND json_extract(artifact.patch, '$.format') = 'tixologyWorkflowArtifactV1'
      AND json_extract(artifact.patch, '$.sha256') = artifact.sha256
    GROUP BY artifact.task_id, artifact.event_id
    HAVING count(*) = json_array_length(artifact.patch, '$.chunks')
      AND min(part.part) = 0 AND max(part.part) = count(*) - 1
      AND sum(length(part.data)) = 2 * json_extract(artifact.patch, '$.bytes')
)
BEGIN SELECT RAISE(ABORT, 'workflow artifact attachment requires a complete verified upload'); END;

CREATE TRIGGER workflow_working_artifact_attachment_no_update
BEFORE UPDATE ON workflow_working_artifact_attachments
BEGIN SELECT RAISE(ABORT, 'workflow artifact attachments are immutable'); END;

CREATE TRIGGER workflow_working_artifact_attachment_no_delete
BEFORE DELETE ON workflow_working_artifact_attachments
BEGIN SELECT RAISE(ABORT, 'workflow artifact attachments are immutable'); END;

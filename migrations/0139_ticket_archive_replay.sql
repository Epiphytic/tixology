-- Materialize receipt references once, keeping archive lookups indexed.
-- The empty reference marks an unreadable or unknown envelope.
CREATE TABLE ticket_archive_replay_references (
    kind TEXT NOT NULL,
    principal TEXT NOT NULL,
    operation TEXT NOT NULL,
    reference TEXT NOT NULL,
    PRIMARY KEY (kind, principal, operation, reference)
) STRICT, WITHOUT ROWID;
CREATE INDEX ticket_archive_replay_reference ON ticket_archive_replay_references(reference);

INSERT INTO ticket_archive_replay_references
SELECT DISTINCT 'handoff', r.principal, r.operation, ref.value
FROM (SELECT source.principal AS principal, source.idempotency_key AS operation, source.workflow_task_id, CASE WHEN json_valid(source.response) THEN source.response ELSE 'null' END AS envelope FROM task_handoffs AS source) AS r
JOIN json_each((SELECT json_group_array(value) FROM (
    SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope, '$.task')
        WHERE type = 'text' AND key IN ('id', 'path') AND value <> ''
    UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.task.id') = 'text', 0) = 0
    UNION ALL SELECT r.workflow_task_id WHERE COALESCE(r.workflow_task_id, '') <> ''
))) AS ref;

CREATE TRIGGER ticket_archive_replay_handoff_insert
AFTER INSERT ON task_handoffs
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'handoff'
      AND principal = NEW.principal AND operation = NEW.idempotency_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'handoff', r.principal, r.operation, ref.value
    FROM (SELECT NEW.principal AS principal, NEW.idempotency_key AS operation, NEW.workflow_task_id, CASE WHEN json_valid(NEW.response) THEN NEW.response ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope, '$.task')
        WHERE type = 'text' AND key IN ('id', 'path') AND value <> ''
        UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.task.id') = 'text', 0) = 0
        UNION ALL SELECT r.workflow_task_id WHERE COALESCE(r.workflow_task_id, '') <> ''
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_handoff_update
AFTER UPDATE ON task_handoffs
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'handoff'
      AND principal = OLD.principal AND operation = OLD.idempotency_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'handoff', r.principal, r.operation, ref.value
    FROM (SELECT NEW.principal AS principal, NEW.idempotency_key AS operation, NEW.workflow_task_id, CASE WHEN json_valid(NEW.response) THEN NEW.response ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope, '$.task')
        WHERE type = 'text' AND key IN ('id', 'path') AND value <> ''
        UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.task.id') = 'text', 0) = 0
        UNION ALL SELECT r.workflow_task_id WHERE COALESCE(r.workflow_task_id, '') <> ''
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_handoff_delete
AFTER DELETE ON task_handoffs
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'handoff'
      AND principal = OLD.principal AND operation = OLD.idempotency_key;
END;

INSERT INTO ticket_archive_replay_references
SELECT DISTINCT 'capture', r.principal, r.operation, ref.value
FROM (SELECT source.principal AS principal, source.request_key AS operation, source.parent_id, source.source_id, CASE WHEN json_valid(source.response) THEN source.response ELSE 'null' END AS envelope FROM finding_capture_receipts AS source) AS r
JOIN json_each((SELECT json_group_array(value) FROM (
    SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_tree(r.envelope) WHERE type = 'text' AND value <> '' AND key IN ('id', 'path', 'discovered_from', 'parent')
    UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.id') = 'text', 0) = 0
    UNION ALL SELECT r.parent_id WHERE COALESCE(r.parent_id, '') <> ''
    UNION ALL SELECT r.source_id WHERE COALESCE(r.source_id, '') <> ''
))) AS ref;

CREATE TRIGGER ticket_archive_replay_capture_insert
AFTER INSERT ON finding_capture_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'capture'
      AND principal = NEW.principal AND operation = NEW.request_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'capture', r.principal, r.operation, ref.value
    FROM (SELECT NEW.principal AS principal, NEW.request_key AS operation, NEW.parent_id, NEW.source_id, CASE WHEN json_valid(NEW.response) THEN NEW.response ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_tree(r.envelope) WHERE type = 'text' AND value <> '' AND key IN ('id', 'path', 'discovered_from', 'parent')
        UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.id') = 'text', 0) = 0
        UNION ALL SELECT r.parent_id WHERE COALESCE(r.parent_id, '') <> ''
        UNION ALL SELECT r.source_id WHERE COALESCE(r.source_id, '') <> ''
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_capture_update
AFTER UPDATE ON finding_capture_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'capture'
      AND principal = OLD.principal AND operation = OLD.request_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'capture', r.principal, r.operation, ref.value
    FROM (SELECT NEW.principal AS principal, NEW.request_key AS operation, NEW.parent_id, NEW.source_id, CASE WHEN json_valid(NEW.response) THEN NEW.response ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_tree(r.envelope) WHERE type = 'text' AND value <> '' AND key IN ('id', 'path', 'discovered_from', 'parent')
        UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.id') = 'text', 0) = 0
        UNION ALL SELECT r.parent_id WHERE COALESCE(r.parent_id, '') <> ''
        UNION ALL SELECT r.source_id WHERE COALESCE(r.source_id, '') <> ''
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_capture_delete
AFTER DELETE ON finding_capture_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'capture'
      AND principal = OLD.principal AND operation = OLD.request_key;
END;

INSERT INTO ticket_archive_replay_references
SELECT DISTINCT 'phase', r.principal, r.operation, ref.value
FROM (SELECT source.principal AS principal, source.operation_key AS operation, CASE WHEN json_valid(source.response) THEN source.response ELSE 'null' END AS envelope FROM phase_plan_receipts AS source) AS r
JOIN json_each((SELECT json_group_array(value) FROM (
    SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_tree(r.envelope) WHERE type = 'text' AND value <> '' AND key IN ('id', 'path', 'from_id', 'to_id', 'from', 'to', 'task_id', 'phase')
    UNION ALL SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope, '$.task_ids')
        WHERE type = 'text' AND value <> ''
    UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.task_ids') = 'object', 0) = 0
))) AS ref;

CREATE TRIGGER ticket_archive_replay_phase_insert
AFTER INSERT ON phase_plan_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'phase'
      AND principal = NEW.principal AND operation = NEW.operation_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'phase', r.principal, r.operation, ref.value
    FROM (SELECT NEW.principal AS principal, NEW.operation_key AS operation, CASE WHEN json_valid(NEW.response) THEN NEW.response ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_tree(r.envelope) WHERE type = 'text' AND value <> '' AND key IN ('id', 'path', 'from_id', 'to_id', 'from', 'to', 'task_id', 'phase')
    UNION ALL SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope, '$.task_ids')
        WHERE type = 'text' AND value <> ''
        UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.task_ids') = 'object', 0) = 0
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_phase_update
AFTER UPDATE ON phase_plan_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'phase'
      AND principal = OLD.principal AND operation = OLD.operation_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'phase', r.principal, r.operation, ref.value
    FROM (SELECT NEW.principal AS principal, NEW.operation_key AS operation, CASE WHEN json_valid(NEW.response) THEN NEW.response ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_tree(r.envelope) WHERE type = 'text' AND value <> '' AND key IN ('id', 'path', 'from_id', 'to_id', 'from', 'to', 'task_id', 'phase')
    UNION ALL SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope, '$.task_ids')
        WHERE type = 'text' AND value <> ''
        UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope, '$.task_ids') = 'object', 0) = 0
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_phase_delete
AFTER DELETE ON phase_plan_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'phase'
      AND principal = OLD.principal AND operation = OLD.operation_key;
END;

INSERT INTO ticket_archive_replay_references
SELECT DISTINCT 'budget', r.principal, r.operation, ref.value
FROM (SELECT source.actor AS principal, source.operation_key AS operation, source.root_id, source.task_id, CASE WHEN json_valid(source.receipt) THEN source.receipt ELSE 'null' END AS envelope FROM workflow_budget_finding_receipts AS source) AS r
JOIN json_each((SELECT json_group_array(value) FROM (
    SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope)
        WHERE type = 'text' AND key = 'child_id' AND value <> ''
    UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope) = 'object', 0) = 0
    UNION ALL SELECT r.root_id WHERE COALESCE(r.root_id, '') <> ''
    UNION ALL SELECT r.task_id WHERE COALESCE(r.task_id, '') <> ''
))) AS ref;

CREATE TRIGGER ticket_archive_replay_budget_insert
AFTER INSERT ON workflow_budget_finding_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'budget'
      AND principal = NEW.actor AND operation = NEW.operation_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'budget', r.principal, r.operation, ref.value
    FROM (SELECT NEW.actor AS principal, NEW.operation_key AS operation, NEW.root_id, NEW.task_id, CASE WHEN json_valid(NEW.receipt) THEN NEW.receipt ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope)
        WHERE type = 'text' AND key = 'child_id' AND value <> ''
    UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope) = 'object', 0) = 0
        UNION ALL SELECT r.root_id WHERE COALESCE(r.root_id, '') <> ''
        UNION ALL SELECT r.task_id WHERE COALESCE(r.task_id, '') <> ''
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_budget_update
AFTER UPDATE ON workflow_budget_finding_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'budget'
      AND principal = OLD.actor AND operation = OLD.operation_key;
    INSERT INTO ticket_archive_replay_references
    SELECT DISTINCT 'budget', r.principal, r.operation, ref.value
    FROM (SELECT NEW.actor AS principal, NEW.operation_key AS operation, NEW.root_id, NEW.task_id, CASE WHEN json_valid(NEW.receipt) THEN NEW.receipt ELSE 'null' END AS envelope) AS r
    JOIN json_each((SELECT json_group_array(value) FROM (
        SELECT CASE WHEN length(value) <= 1024 THEN value ELSE '' END AS value FROM json_each(r.envelope)
        WHERE type = 'text' AND key = 'child_id' AND value <> ''
    UNION ALL SELECT '' WHERE COALESCE(json_type(r.envelope) = 'object', 0) = 0
        UNION ALL SELECT r.root_id WHERE COALESCE(r.root_id, '') <> ''
        UNION ALL SELECT r.task_id WHERE COALESCE(r.task_id, '') <> ''
    ))) AS ref;
END;

CREATE TRIGGER ticket_archive_replay_budget_delete
AFTER DELETE ON workflow_budget_finding_receipts
BEGIN
    DELETE FROM ticket_archive_replay_references WHERE kind = 'budget'
      AND principal = OLD.actor AND operation = OLD.operation_key;
END;

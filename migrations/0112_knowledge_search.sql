CREATE TABLE knowledge_search_documents (
    key INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    id TEXT NOT NULL,
    path TEXT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    aliases TEXT NOT NULL,
    scope TEXT NOT NULL,
    UNIQUE (kind, id)
) STRICT;
CREATE INDEX knowledge_search_document_paths ON knowledge_search_documents(kind, path);

CREATE VIRTUAL TABLE knowledge_search_fts USING fts5(
    title, body, aliases, scope,
    content = 'knowledge_search_documents', content_rowid = 'key',
    tokenize = 'unicode61 remove_diacritics 2', prefix = '2 3 4'
);

CREATE VIEW knowledge_search_nodes AS
SELECT n.id, n.path, n.title,
       CASE substr(n.path, 1, 6) WHEN '/task/' THEN 'ticket' WHEN '/spec/' THEN 'spec' ELSE 'history' END AS kind,
       trim(COALESCE(CASE json_type(n.document, '$.summary') WHEN 'text' THEN n.document ->> '$.summary' END, '') || ' ' ||
            COALESCE(CASE json_type(n.document, '$.description') WHEN 'text' THEN n.document ->> '$.description' END, '') || ' ' ||
            COALESCE(CASE json_type(n.document, '$.body') WHEN 'text' THEN n.document ->> '$.body' END, '')) AS body,
       n.id || COALESCE(' ' || (
           SELECT group_concat(value, ' ') FROM json_each(n.document, '$.aliases')
           WHERE json_type(n.document, '$.aliases') = 'array' AND type = 'text'
       ), '') AS aliases,
       (
           WITH RECURSIVE ancestors(end_pos) AS (
               SELECT instr(substr(n.path, 2), '/') + 1
               UNION ALL
               SELECT end_pos + NULLIF(instr(substr(n.path, end_pos + 1), '/'), 0) FROM ancestors
               WHERE end_pos < length(n.path)
           )
           SELECT group_concat(hex(substr(n.path, 1, end_pos)), ' ') FROM ancestors
       ) AS scope
FROM nodes n;

CREATE VIEW knowledge_search_comments AS
SELECT t.rowid AS sequence, json_array(t.task_id, t.owner, t.claim_id, t.turn_id) AS id, n.path,
       '' AS title, t.comment AS body, '' AS aliases, n.scope
FROM task_turn_updates t JOIN knowledge_search_nodes n ON n.id = t.task_id
WHERE n.kind = 'ticket' AND t.kind IN ('comment', 'turn_update')
  AND lower(trim(t.comment, char(9) || char(10) || char(13) || ' '))
      NOT IN ('', 'heartbeat', 'heartbeat.', 'lease renewed', 'lease renewed.');

CREATE VIEW knowledge_search_memory AS
SELECT id, NULL AS path, '' AS title, body, id AS aliases, 'MEMORY' AS scope
FROM knowledge_memory WHERE disposition = 'published' AND ended_at IS NULL AND pruned_at IS NULL;

CREATE VIEW knowledge_search_sources AS
SELECT kind, id, path, title, body, aliases, scope FROM knowledge_search_nodes
UNION ALL
SELECT 'comment', id, path, title, body, aliases, scope FROM knowledge_search_comments
UNION ALL
SELECT 'memory', id, path, title, body, aliases, scope FROM knowledge_search_memory;

INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
SELECT kind, id, path, title, body, aliases, scope FROM knowledge_search_sources;
INSERT INTO knowledge_search_fts(knowledge_search_fts) VALUES ('rebuild');

CREATE TRIGGER knowledge_search_document_insert AFTER INSERT ON knowledge_search_documents
BEGIN
    INSERT INTO knowledge_search_fts(rowid, title, body, aliases, scope)
    VALUES (NEW.key, NEW.title, NEW.body, NEW.aliases, NEW.scope);
END;
CREATE TRIGGER knowledge_search_document_delete AFTER DELETE ON knowledge_search_documents
BEGIN
    INSERT INTO knowledge_search_fts(knowledge_search_fts, rowid, title, body, aliases, scope)
    VALUES ('delete', OLD.key, OLD.title, OLD.body, OLD.aliases, OLD.scope);
END;

CREATE TRIGGER knowledge_search_node_insert AFTER INSERT ON nodes
BEGIN
    INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
    SELECT kind, id, path, title, body, aliases, scope FROM knowledge_search_nodes WHERE id = NEW.id;
END;
CREATE TRIGGER knowledge_search_node_update AFTER UPDATE OF id, path, title, document ON nodes
WHEN OLD.id IS NOT NEW.id OR OLD.path IS NOT NEW.path OR OLD.title IS NOT NEW.title OR OLD.document IS NOT NEW.document
BEGIN
    DELETE FROM knowledge_search_documents WHERE kind IN ('spec', 'history', 'ticket') AND id = OLD.id;
    INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
    SELECT kind, id, path, title, body, aliases, scope FROM knowledge_search_nodes WHERE id = NEW.id;
    DELETE FROM knowledge_search_documents WHERE kind = 'comment' AND path = OLD.path AND OLD.path IS NOT NEW.path;
    INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
    SELECT 'comment', id, path, title, body, aliases, scope FROM knowledge_search_comments
    WHERE path = NEW.path AND OLD.path IS NOT NEW.path;
END;
CREATE TRIGGER knowledge_search_node_delete AFTER DELETE ON nodes
BEGIN
    DELETE FROM knowledge_search_documents WHERE kind IN ('spec', 'history', 'ticket') AND id = OLD.id;
    DELETE FROM knowledge_search_documents WHERE kind = 'comment' AND path = OLD.path;
END;

CREATE TRIGGER knowledge_search_comment_insert AFTER INSERT ON task_turn_updates
BEGIN
    INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
    SELECT 'comment', id, path, title, body, aliases, scope FROM knowledge_search_comments WHERE sequence = NEW.rowid;
END;
CREATE TRIGGER knowledge_search_comment_update AFTER UPDATE OF comment, kind ON task_turn_updates
WHEN OLD.comment IS NOT NEW.comment OR OLD.kind IS NOT NEW.kind
BEGIN
    DELETE FROM knowledge_search_documents
    WHERE kind = 'comment' AND id = json_array(OLD.task_id, OLD.owner, OLD.claim_id, OLD.turn_id);
    INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
    SELECT 'comment', id, path, title, body, aliases, scope FROM knowledge_search_comments WHERE sequence = NEW.rowid;
END;
CREATE TRIGGER knowledge_search_comment_delete AFTER DELETE ON task_turn_updates
BEGIN
    DELETE FROM knowledge_search_documents
    WHERE kind = 'comment' AND id = json_array(OLD.task_id, OLD.owner, OLD.claim_id, OLD.turn_id);
END;

CREATE TRIGGER knowledge_search_memory_insert AFTER INSERT ON knowledge_memory
BEGIN
    INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
    SELECT 'memory', id, path, title, body, aliases, scope FROM knowledge_search_memory WHERE id = NEW.id;
END;
CREATE TRIGGER knowledge_search_memory_update AFTER UPDATE OF body, disposition, ended_at, pruned_at ON knowledge_memory
WHEN OLD.body IS NOT NEW.body OR OLD.disposition IS NOT NEW.disposition
    OR OLD.ended_at IS NOT NEW.ended_at OR OLD.pruned_at IS NOT NEW.pruned_at
BEGIN
    DELETE FROM knowledge_search_documents WHERE kind = 'memory' AND id = OLD.id;
    INSERT INTO knowledge_search_documents(kind, id, path, title, body, aliases, scope)
    SELECT 'memory', id, path, title, body, aliases, scope FROM knowledge_search_memory WHERE id = NEW.id;
END;

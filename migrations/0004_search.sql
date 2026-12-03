-- Replace the tokenizer probe from version 1 with the project memory index.
DROP TABLE node_fts;
CREATE VIRTUAL TABLE node_fts USING fts5(
    title, summary, aliases, scope, path UNINDEXED,
    tokenize = 'unicode61 remove_diacritics 2',
    prefix = '2 3 4'
);

-- Index one exact term per ancestor (including the node itself). Intersect
-- scope and content posting lists without expanding a prefix over distinct paths.
-- Hex encoding preserves segment boundaries through the tokenizer.
CREATE VIEW node_search_source AS
    SELECT rowid, title,
           CASE json_type(document, '$.summary')
               WHEN 'text' THEN json_extract(document, '$.summary')
               ELSE ''
           END AS summary,
           COALESCE((
               SELECT group_concat(value, ' ')
               FROM json_each(
                   CASE json_type(document, '$.aliases')
                       WHEN 'array' THEN json_extract(document, '$.aliases')
                       ELSE '[]'
                   END
               )
               WHERE type = 'text'
           ), '') AS aliases,
           (
               WITH RECURSIVE ancestors(end_pos) AS (
                   SELECT instr(substr(nodes.path, 2), '/') + 1
                   UNION ALL
                   SELECT end_pos + NULLIF(instr(substr(nodes.path, end_pos + 1), '/'), 0)
                   FROM ancestors
                   WHERE end_pos < length(nodes.path)
               )
               SELECT group_concat(hex(substr(nodes.path, 1, end_pos)), ' ')
               FROM ancestors
           ) AS scope,
           path
    FROM nodes
    WHERE (path >= '/spec/' AND path < '/spec0')
       OR (path >= '/history/' AND path < '/history0');

INSERT INTO node_fts(rowid, title, summary, aliases, scope, path)
    SELECT rowid, title, summary, aliases, scope, path FROM node_search_source;

CREATE TRIGGER node_fts_insert AFTER INSERT ON nodes
WHEN substr(new.path, 1, 6) = '/spec/' OR substr(new.path, 1, 9) = '/history/'
BEGIN
    INSERT INTO node_fts(rowid, title, summary, aliases, scope, path)
        SELECT rowid, title, summary, aliases, scope, path
        FROM node_search_source WHERE rowid = new.rowid;
END;

CREATE TRIGGER node_fts_update AFTER UPDATE OF title, document ON nodes
WHEN (substr(new.path, 1, 6) = '/spec/' OR substr(new.path, 1, 9) = '/history/')
    AND (old.title != new.title OR old.document != new.document)
BEGIN
    DELETE FROM node_fts WHERE rowid = old.rowid;
    INSERT INTO node_fts(rowid, title, summary, aliases, scope, path)
        SELECT rowid, title, summary, aliases, scope, path
        FROM node_search_source WHERE rowid = new.rowid;
END;

CREATE TRIGGER node_fts_delete AFTER DELETE ON nodes
WHEN substr(old.path, 1, 6) = '/spec/' OR substr(old.path, 1, 9) = '/history/'
BEGIN
    DELETE FROM node_fts WHERE rowid = old.rowid;
END;

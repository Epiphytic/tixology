CREATE TABLE rdf_search_entities (
    key INTEGER PRIMARY KEY,
    revision TEXT NOT NULL REFERENCES rdf_index_revisions(id),
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL,
    entity_kind TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    aliases TEXT NOT NULL,
    files TEXT NOT NULL,
    scope TEXT NOT NULL,
    required_nodes TEXT NOT NULL DEFAULT '[]',
    evidence TEXT NOT NULL DEFAULT '[]',
    UNIQUE (revision, subject)
) STRICT;
CREATE INDEX rdf_search_entities_revision ON rdf_search_entities(revision);
CREATE INDEX rdf_search_entities_binding ON rdf_search_entities(destination, source);

CREATE VIRTUAL TABLE rdf_search_fts USING fts5(
    title, body, aliases, files, scope,
    content = 'rdf_search_entities', content_rowid = 'key',
    tokenize = 'unicode61 remove_diacritics 2', prefix = '2 3 4'
);

CREATE TRIGGER rdf_search_entities_insert AFTER INSERT ON rdf_search_entities
BEGIN
    INSERT INTO rdf_search_fts(rowid, title, body, aliases, files, scope)
    VALUES (NEW.key, NEW.title, NEW.body, NEW.aliases, NEW.files, NEW.scope);
END;

CREATE TRIGGER rdf_search_entities_delete AFTER DELETE ON rdf_search_entities
BEGIN
    INSERT INTO rdf_search_fts(rdf_search_fts, rowid, title, body, aliases, files, scope)
    VALUES ('delete', OLD.key, OLD.title, OLD.body, OLD.aliases, OLD.files, OLD.scope);
END;

CREATE TRIGGER rdf_search_entities_update AFTER UPDATE OF title, body, aliases, files, scope ON rdf_search_entities
BEGIN
    INSERT INTO rdf_search_fts(rdf_search_fts, rowid, title, body, aliases, files, scope)
    VALUES ('delete', OLD.key, OLD.title, OLD.body, OLD.aliases, OLD.files, OLD.scope);
    INSERT INTO rdf_search_fts(rowid, title, body, aliases, files, scope)
    VALUES (NEW.key, NEW.title, NEW.body, NEW.aliases, NEW.files, NEW.scope);
END;

CREATE TABLE nodes (
    id TEXT NOT NULL PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL
);

CREATE TABLE edges (
    from_id TEXT NOT NULL REFERENCES nodes(id),
    to_id TEXT NOT NULL REFERENCES nodes(id),
    PRIMARY KEY (from_id, to_id)
);

CREATE INDEX edges_to_id ON edges(to_id, from_id);

-- Probe tokenizer support without including nodes in the search index.
CREATE VIRTUAL TABLE node_fts USING fts5(title, tokenize = 'unicode61');

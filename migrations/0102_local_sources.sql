CREATE TABLE rdf_local_sources (
    destination TEXT NOT NULL,
    source TEXT NOT NULL,
    PRIMARY KEY (destination,source)
);

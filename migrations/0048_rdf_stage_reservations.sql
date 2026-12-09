UPDATE rdf_stages SET bytes=bytes
    + length(CAST(manifest AS BLOB))
    + length(CAST(destination AS BLOB))
    + length(CAST(source AS BLOB))
    + length(CAST(owner AS BLOB))
    + coalesce(length(CAST(operation AS BLOB)),0)
    + 128 * ((length(manifest) - 32) / 80)
    + 512
WHERE version IS NULL;

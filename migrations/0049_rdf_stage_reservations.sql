-- The first eight manifest bytes are the header. The next four encode the
-- base IRI byte length in big-endian order. The base is limited to 4096 bytes.
-- Only the last four hex digits of this length can be nonzero.
WITH base_lengths AS (
    SELECT id,
        (instr('0123456789abcdef',substr(manifest,21,1))-1) * 4096
        + (instr('0123456789abcdef',substr(manifest,22,1))-1) * 256
        + (instr('0123456789abcdef',substr(manifest,23,1))-1) * 16
        + (instr('0123456789abcdef',substr(manifest,24,1))-1) AS base_bytes
    FROM rdf_stages WHERE version IS NULL
)
UPDATE rdf_stages SET bytes=bytes
    + length(CAST(manifest AS BLOB))
    + length(CAST(destination AS BLOB))
    + length(CAST(source AS BLOB))
    + length(CAST(owner AS BLOB))
    + coalesce(length(CAST(operation AS BLOB)),0)
    + 128 * ((length(manifest) - 32 - 2 * base_bytes) / 80)
    + 512
FROM base_lengths
WHERE rdf_stages.id=base_lengths.id;

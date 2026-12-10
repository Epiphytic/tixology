WITH pending AS MATERIALIZED (
    SELECT DISTINCT part.value ->> 0 AS statement, part.value ->> 1 AS forward, part.value ->> 2 AS reverse
    FROM json_each(?2) AS part
    WHERE NOT EXISTS (
        SELECT 1 FROM rdf_validation_named
        WHERE stage_id = ?1 AND statement = part.value ->> 0
    )
)
SELECT 1
FROM pending AS incoming
GROUP BY forward
HAVING count(*) + (
    SELECT count(*) FROM rdf_validation_named AS existing
    WHERE existing.stage_id = ?1 AND existing.adjacency_forward = incoming.forward
) > 4096
UNION ALL
SELECT 1
FROM pending AS incoming
WHERE reverse IS NOT NULL
GROUP BY reverse
HAVING count(*) + (
    SELECT count(*) FROM rdf_validation_named AS existing
    WHERE existing.stage_id = ?1 AND existing.adjacency_reverse = incoming.reverse
) > 4096
LIMIT 1

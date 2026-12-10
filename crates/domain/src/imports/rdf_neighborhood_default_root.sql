-- Cap the index seek before testing partition visibility. Use one extra row
-- to distinguish exhaustion from reaching the default root search budget.
WITH candidates AS MATERIALIZED (
    SELECT entity, partition
    FROM rdf_neighborhood_degree
    WHERE revision = ?1 AND direction = 0 AND entity >= '<' AND entity < '='
    ORDER BY entity, partition
    LIMIT 65
), bounded AS MATERIALIZED (
    SELECT entity, partition FROM candidates ORDER BY entity, partition LIMIT 64
)
SELECT (
    SELECT bounded.entity
    FROM bounded
    JOIN rdf_neighborhood_partitions AS partitions ON partitions.id = bounded.partition
    WHERE partitions.required_count = (
        SELECT count(*)
        FROM rdf_neighborhood_requirements AS requirements
        CROSS JOIN nodes ON nodes.id = requirements.node_id
        WHERE requirements.partition = bounded.partition
          AND EXISTS (
              SELECT 1 FROM json_each(?2) AS branch
              WHERE nodes.path >= branch.value ->> 0 AND nodes.path < branch.value ->> 1
          )
    )
    ORDER BY bounded.entity, bounded.partition
    LIMIT 1
) AS entity, (SELECT count(*) FROM candidates) > 64 AS limited

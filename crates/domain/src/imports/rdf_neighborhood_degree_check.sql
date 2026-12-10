WITH pending AS MATERIALIZED (
    SELECT DISTINCT
        assertion.subject, assertion.predicate, assertion.object,
        item.value ->> 3 AS fingerprint
    FROM json_each(?2) AS item
    CROSS JOIN rdf_assertions AS assertion
      ON assertion.revision = ?1
     AND assertion.subject = item.value ->> 0
     AND assertion.predicate = item.value ->> 1
     AND assertion.object = item.value ->> 2
    WHERE assertion.neighborhood_partition IS NULL
),
charges AS (
    SELECT fingerprint, 0 AS direction, subject AS entity, count(*) AS size
    FROM pending GROUP BY fingerprint, subject
    UNION ALL
    SELECT fingerprint, 1 AS direction, object AS entity, count(*) AS size
    FROM pending
    WHERE substr(object, 1, 1) = '<' OR substr(object, 1, 2) = '_:'
    GROUP BY fingerprint, object
)
SELECT revision.stage_id IS NOT NULL AS staged
FROM charges
JOIN rdf_index_revisions AS revision ON revision.id = ?1
LEFT JOIN rdf_neighborhood_partitions AS partition
  ON partition.revision = revision.id AND partition.fingerprint = charges.fingerprint
LEFT JOIN rdf_neighborhood_degree AS degree
  ON degree.revision = revision.id AND degree.direction = charges.direction
 AND degree.entity = charges.entity AND degree.partition = partition.id
WHERE charges.size + coalesce(degree.degree, 0) > 4096
LIMIT 1

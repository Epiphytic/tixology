-- Only current/rechecked readable source revision IDs enter this query.
-- A bounded keyset page examines partition metadata and current node paths
-- without fetching any assertion in a prohibited partition.
SELECT degree.revision, degree.partition
FROM rdf_neighborhood_degree AS degree
JOIN rdf_neighborhood_partitions AS partitions
  ON partitions.id = degree.partition AND partitions.revision = degree.revision
WHERE degree.revision IN (SELECT value FROM json_each(?1))
  AND degree.direction = ?2 AND degree.entity = ?3
  AND (degree.revision, degree.partition) > (?4, ?5)
  AND partitions.required_count = (
      SELECT count(*)
      FROM rdf_neighborhood_requirements AS requirements
      CROSS JOIN nodes ON nodes.id = requirements.node_id
      WHERE requirements.partition = degree.partition
        AND EXISTS (
            SELECT 1 FROM json_each(?6) AS branch
            WHERE nodes.path >= branch.value ->> 0 AND nodes.path < branch.value ->> 1
        )
  )
ORDER BY degree.revision, degree.partition
LIMIT ?7

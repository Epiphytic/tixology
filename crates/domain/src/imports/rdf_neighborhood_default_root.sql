-- Seek the first readable named subject in one authorized project source.
SELECT degree.entity
FROM rdf_neighborhood_degree AS degree
JOIN rdf_neighborhood_partitions AS partitions
  ON partitions.id = degree.partition AND partitions.revision = degree.revision
WHERE degree.revision = ?1 AND degree.direction = 0
  AND degree.entity >= '<' AND degree.entity < '='
  AND partitions.required_count = (
      SELECT count(*)
      FROM rdf_neighborhood_requirements AS requirements
      CROSS JOIN nodes ON nodes.id = requirements.node_id
      WHERE requirements.partition = degree.partition
        AND EXISTS (
            SELECT 1 FROM json_each(?2) AS branch
            WHERE nodes.path >= branch.value ->> 0 AND nodes.path < branch.value ->> 1
        )
  )
ORDER BY degree.entity, degree.partition
LIMIT 1

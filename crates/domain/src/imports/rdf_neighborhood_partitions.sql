-- Start with the entity's bounded partition metadata and point-look up the
-- current path of each required node. Scanning even one readable subtree
-- would make unrelated project size a factor in every entity lookup.
SELECT degree.partition
FROM rdf_neighborhood_degree AS degree
JOIN rdf_neighborhood_partitions AS partitions
  ON partitions.id = degree.partition AND partitions.revision = degree.revision
WHERE degree.revision = ?1 AND degree.direction = ?2
  AND degree.entity = ?3 AND degree.partition > ?4
  AND partitions.required_count = (
      SELECT count(*)
      FROM rdf_neighborhood_requirements AS requirements
      CROSS JOIN nodes ON nodes.id = requirements.node_id
      WHERE requirements.partition = degree.partition
        AND EXISTS (
            SELECT 1 FROM json_each(?5) AS branch
            WHERE nodes.path >= branch.value ->> 0 AND nodes.path < branch.value ->> 1
        )
  )
ORDER BY degree.partition
LIMIT ?6

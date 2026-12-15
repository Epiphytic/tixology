use super::*;

const MAX_ROWS: usize = 1024;
const MAX_BYTES: usize = 256 * 1024;

pub(crate) fn work_limit() -> Failure {
    Failure::new(429, "previous work query exceeds its work limit")
}

pub(crate) struct KnowledgeGraph<'a, 'db> {
    operation: &'a Operation<'db>,
    bindings: Option<[Value; 2]>,
    pub(crate) complete: bool,
    pub(crate) incomplete_reason: Option<&'static str>,
}

#[derive(Deserialize)]
pub(crate) struct KnowledgeAssertion {
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub destination: String,
    pub source: String,
    pub version: i64,
}

impl Operation<'_> {
    pub(crate) fn knowledge_graph(
        &self,
        branches: Vec<String>,
    ) -> Result<KnowledgeGraph<'_, '_>, Failure> {
        let ranges = read_ranges(branches)?;
        let (sources, complete, incomplete_reason) =
            match self.select_neighborhood_sources(&ranges, false)? {
                SourceSelection::Indexed {
                    revisions,
                    complete,
                } => (revisions, complete, None),
                SourceSelection::IndexUnavailable => (vec![], false, None),
                SourceSelection::SourceLimit => (vec![], false, Some("source_limit")),
            };
        Ok(KnowledgeGraph {
            operation: self,
            bindings: (!sources.is_empty()).then(|| {
                [
                    json!(json!(sources).to_string()),
                    json!(json!(ranges).to_string()),
                ]
            }),
            complete,
            incomplete_reason,
        })
    }
}

impl KnowledgeGraph<'_, '_> {
    pub(crate) fn by_object(
        &self,
        predicates: &[&str],
        object: &str,
        file_path: Option<&str>,
    ) -> Result<Vec<KnowledgeAssertion>, Failure> {
        // Match exact RDF terms through the reverse index. The additional file
        // selector reads the GitHub link forms in repository ontologies.
        let exact = "SELECT a.revision,a.subject,a.predicate,a.object,a.neighborhood_partition
                     FROM json_each(?1) s CROSS JOIN json_each(?3) p
                     CROSS JOIN rdf_assertions a ON a.revision=s.value
                         AND a.object=?4 AND a.predicate=p.value";
        let file = "
            SELECT a.revision,a.subject,a.predicate,a.object,a.neighborhood_partition
            FROM json_each(?1) s CROSS JOIN rdf_assertions a ON a.revision=s.value
            WHERE a.predicate IN ('urn:tixology:repo:implementedBy','urn:tixology:repo:verifiedBy',
                                  'urn:tixology:repo:evidence')
              AND a.object GLOB '<https://github.com/*/*/blob/*'
              AND (
                  substr(a.object, -length(?5)-2) = '/' || ?5 || '>'
                  OR substr(a.object, instr(a.object,'#')-length(?5)-1, length(?5)+1) = '/' || ?5
              )
        ";
        let select = if file_path.is_some() {
            format!("{exact} UNION ALL {file}")
        } else {
            exact.to_owned()
        };
        self.assertions(
            &select,
            [
                json!(json!(predicates).to_string()),
                json!(object),
                json!(file_path),
            ],
        )
    }

    pub(crate) fn adjacent(
        &self,
        frontier: &BTreeSet<String>,
        outgoing: &[&str],
        incoming: &[&str],
    ) -> Result<Vec<KnowledgeAssertion>, Failure> {
        self.assertions(
            "SELECT a.revision,a.subject,a.predicate,a.object,a.neighborhood_partition
             FROM json_each(?1) s CROSS JOIN json_each(?3) f
             CROSS JOIN rdf_assertions a ON a.revision=s.value AND a.subject=f.value
             WHERE a.predicate IN (SELECT value FROM json_each(?4))
             UNION ALL
             SELECT a.revision,a.subject,a.predicate,a.object,a.neighborhood_partition
             FROM json_each(?1) s CROSS JOIN json_each(?3) f
             CROSS JOIN rdf_assertions a ON a.revision=s.value AND a.object=f.value
             WHERE a.predicate IN (SELECT value FROM json_each(?5))",
            [
                json!(json!(frontier).to_string()),
                json!(json!(outgoing).to_string()),
                json!(json!(incoming).to_string()),
            ],
        )
    }

    fn assertions(
        &self,
        select: &str,
        arguments: [Value; 3],
    ) -> Result<Vec<KnowledgeAssertion>, Failure> {
        let Some([sources, ranges]) = &self.bindings else {
            return Ok(vec![]);
        };
        let sql = format!(
            "WITH matches AS (
                 SELECT r.destination,r.source,r.version,a.subject,a.predicate,a.object
                 FROM ({select}) a
                 CROSS JOIN rdf_index_revisions r ON r.id=a.revision
                 CROSS JOIN import_graphs h ON h.destination=r.destination
                     AND h.source=r.source AND h.version=r.version
                 CROSS JOIN rdf_neighborhood_partitions p ON p.id=a.neighborhood_partition
                 WHERE p.required_count=(
                     SELECT count(*) FROM rdf_neighborhood_requirements q
                     CROSS JOIN nodes n ON n.id=q.node_id
                     WHERE q.partition=p.id AND EXISTS (
                         SELECT 1 FROM json_each(?2) b
                         WHERE n.path>=b.value->>0 AND n.path<b.value->>1
                     )
                 )
                 LIMIT ?6
             ), sized AS (
                 SELECT *, sum(length(CAST(subject AS BLOB))+length(CAST(predicate AS BLOB))+
                               length(CAST(object AS BLOB))+length(CAST(destination AS BLOB))+
                               length(CAST(source AS BLOB))+128) OVER (ROWS UNBOUNDED PRECEDING) AS bytes
                 FROM matches
             )
             SELECT destination,source,version,CASE WHEN bytes<=?7 THEN subject END AS subject,
                 CASE WHEN bytes<=?7 THEN predicate END AS predicate,
                 CASE WHEN bytes<=?7 THEN object END AS object FROM sized"
        );
        let [a, b, c] = arguments;
        let rows = self.operation.query(
            &sql,
            &[
                sources.clone(),
                ranges.clone(),
                a,
                b,
                c,
                json!(MAX_ROWS + 1),
                json!(MAX_BYTES),
            ],
        )?;
        if rows.len() > MAX_ROWS || rows.iter().any(|row| row["object"].is_null()) {
            return Err(work_limit());
        }
        rows.into_iter()
            .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
            .collect()
    }
}

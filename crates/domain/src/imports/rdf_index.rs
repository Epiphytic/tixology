use oxrdf::Triple;
use oxttl::NTriplesParser;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::rdf::iris;
use crate::{Db, Failure, Operation};
use tixology::rdf::packing::MAX_PART_STATEMENTS;

const MAX_INDEX_BYTES: i64 = 128 * 1024 * 1024;
const MAX_INDEX_ASSERTIONS: i64 = 256 * 1024;
const MAX_INDEX_REVISIONS: i64 = 4096;
const HEAD_HISTORY_WINDOW: i64 = 4096;

#[derive(Clone, Copy)]
pub(super) enum IndexBudget {
    Normal,
    ClaimIntake,
}

impl IndexBudget {
    fn limit(self, normal: i64, reserve: i64) -> i64 {
        match self {
            Self::Normal => normal,
            Self::ClaimIntake => normal + reserve,
        }
    }

    fn revisions(self) -> i64 {
        self.limit(MAX_INDEX_REVISIONS, 64)
    }
}

#[derive(Deserialize, PartialEq)]
struct NamedAssertion {
    subject: String,
    predicate: String,
    object: String,
}

impl Operation<'_> {
    pub(super) fn indexed_named_assertions_equal(
        &self,
        left: &str,
        right: &str,
    ) -> Result<bool, Failure> {
        // Both sets have unique keys. Compare equal-sized pages in key
        // order and advance both cursors only when the page matches.
        let mut after = None;
        loop {
            let left_page = self.named_assertion_page(left, after.as_ref())?;
            let right_page = self.named_assertion_page(right, after.as_ref())?;
            if left_page != right_page {
                return Ok(false);
            }
            if left_page.len() < MAX_PART_STATEMENTS {
                return Ok(true);
            }
            after = left_page.into_iter().last();
        }
    }

    fn named_assertion_page(
        &self,
        revision: &str,
        after: Option<&NamedAssertion>,
    ) -> Result<Vec<NamedAssertion>, Failure> {
        let (subject, predicate, object) = after
            .map(|key| {
                (
                    key.subject.as_str(),
                    key.predicate.as_str(),
                    key.object.as_str(),
                )
            })
            .unwrap_or_default();
        // The writer stores IRI subjects as <...> and blank subjects as _:...
        self.query(
            "SELECT subject,predicate,object FROM rdf_assertions
             WHERE revision=?1 AND (subject,predicate,object)>(?2,?3,?4)
                 AND subject>='<' AND subject<'=' AND object NOT GLOB '_:*'
             ORDER BY subject,predicate,object LIMIT ?5",
            &[
                json!(revision),
                json!(subject),
                json!(predicate),
                json!(object),
                json!(MAX_PART_STATEMENTS),
            ],
        )?
        .into_iter()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .collect()
    }

    pub(super) fn create_rdf_index(
        &self,
        budget: IndexBudget,
        id: &str,
        stage: Option<&str>,
        destination: &str,
        source: &str,
        version: Option<i64>,
    ) -> Result<String, Failure> {
        if let Some(stage) = stage
            && let Some(row) = self
                .query(
                    "SELECT id FROM rdf_index_revisions WHERE stage_id=?1",
                    &[json!(stage)],
                )?
                .pop()
        {
            return row["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(Failure::internal);
        }
        let added = self.query(
            "INSERT INTO rdf_index_revisions(id,stage_id,destination,source,version)
             SELECT ?1,?2,?3,?4,?5 WHERE (SELECT count(*) FROM rdf_index_revisions)<?6
             RETURNING id",
            &[
                json!(id),
                json!(stage),
                json!(destination),
                json!(source),
                json!(version),
                json!(budget.revisions()),
            ],
        )?;
        if added.is_empty() {
            return Err(Failure::new(429, "RDF revision storage quota exhausted"));
        }
        Ok(id.to_owned())
    }

    // Keep recent project history, each source's last recorded change, and any version
    // with a retained publication or a live backfill cursor.
    pub(super) fn prune_rdf_head_history(&self) -> Result<(), Failure> {
        self.query(
            "DELETE FROM rdf_source_head_history WHERE sequence IN (
                SELECT h.sequence FROM rdf_source_head_history h
                WHERE h.sequence <= (SELECT value-?1 FROM rdf_publication_sequence)
                AND h.sequence < (
                    SELECT newest.sequence FROM rdf_source_head_history newest
                    WHERE newest.destination=h.destination AND newest.source=h.source
                    ORDER BY newest.sequence DESC LIMIT 1
                )
                AND NOT EXISTS (
                    SELECT 1 FROM rdf_publications p WHERE p.destination=h.destination
                    AND p.source=h.source AND p.version=h.version
                )
                AND NOT EXISTS (
                    SELECT 1 FROM rdf_backfill_pending b WHERE b.destination=h.destination
                    AND b.source=h.source AND b.version=h.version AND b.failure IS NULL
                )
                ORDER BY h.sequence LIMIT 16
             )",
            &[json!(HEAD_HISTORY_WINDOW)],
        )?;
        Ok(())
    }

    pub(super) fn sweep_rdf_index(&self) -> Result<(), Failure> {
        self.prune_rdf_head_history()?;
        sweep_retired_rdf_index(self.db, self.req.now, false)
    }

    pub(super) fn rdf_index_has_capacity(
        &self,
        budget: IndexBudget,
        add_revision: bool,
        bytes: usize,
        rows: usize,
    ) -> Result<bool, Failure> {
        let row = self
            .query(
                "SELECT count(*)+?1<=?2
                 AND coalesce(sum(bytes),0)<=?3-?4
                 AND coalesce(sum(assertions),0)<=?5-?6 AS available
             FROM rdf_index_revisions",
                &[
                    json!(u8::from(add_revision)),
                    json!(budget.revisions()),
                    json!(budget.limit(MAX_INDEX_BYTES, 64 * 1024 * 1024)),
                    json!(index_charge(bytes, rows)),
                    json!(budget.limit(MAX_INDEX_ASSERTIONS, 32 * 1024)),
                    json!(rows),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        Ok(row["available"] == 1)
    }

    pub(super) fn store_rdf_index_part(
        &self,
        revision: &str,
        part: usize,
        content: &str,
        triples: &[Triple],
    ) -> Result<(), Failure> {
        self.query(
            "UPDATE rdf_index_revisions SET bytes=bytes+?2,assertions=assertions+?3 WHERE id=?1",
            &[
                json!(revision),
                json!(index_charge(content.len(), triples.len())),
                json!(triples.len()),
            ],
        )?;
        let digest = format!("{:x}", Sha256::digest(content));
        let args = [json!(digest), json!(content)];
        let inserted = self.query(
            "INSERT INTO rdf_part_content(digest,turtle) VALUES(?1,?2)
             ON CONFLICT(digest) DO NOTHING RETURNING digest",
            &args,
        )?;
        if inserted.is_empty()
            && self
                .query(
                    "SELECT 1 FROM rdf_part_content WHERE digest=?1 AND turtle=?2",
                    &args,
                )?
                .is_empty()
        {
            return Err(Failure::bad_request(
                "RDF part digest does not match stored bytes",
            ));
        }
        self.query(
            "INSERT INTO rdf_index_parts(revision,part,digest) VALUES(?1,?2,?3)",
            &[json!(revision), json!(part), json!(digest)],
        )?;
        self.index_rdf_assertions(revision, part, triples)
    }

    pub(super) fn rebuild_rdf_assertions(
        &self,
        revision: &str,
        part: usize,
        content: &str,
        statements: usize,
    ) -> Result<(), Failure> {
        let triples = parse_rdf_part(content, statements)?;
        self.index_rdf_assertions(revision, part, &triples)
    }

    pub(super) fn verify_rdf_index_part(
        &self,
        revision: &str,
        part: usize,
        content: &str,
    ) -> Result<(), Failure> {
        // Backfill reuses exact bytes and blank labels. Validate the asserted
        // set per batch, including duplicate statements across part boundaries.
        let graph = super::rdf::read_graph(content)?;
        let rows = assertion_rows(graph.iter());
        if !self
            .query(
                "SELECT 1 FROM rdf_index_parts part JOIN rdf_part_content data USING(digest)
             WHERE part.revision=?1 AND part.part=?2 AND data.turtle=?3
             AND (
                 SELECT count(*) FROM rdf_assertions WHERE revision=?1 AND first_part=?2
             ) = (
                 SELECT count(*) FROM json_each(?4) triple WHERE NOT EXISTS (
                     SELECT 1 FROM rdf_assertions prior WHERE revision=?1 AND first_part<?2
                         AND subject=triple.value->>0 AND predicate=triple.value->>1
                         AND object=triple.value->>2
                 )
             ) AND NOT EXISTS (
                 SELECT 1 FROM json_each(?4) triple WHERE NOT EXISTS (
                     SELECT 1 FROM rdf_assertions assertion WHERE revision=?1
                         AND subject=triple.value->>0 AND predicate=triple.value->>1
                         AND object=triple.value->>2
                 )
             )",
                &[
                    json!(revision),
                    json!(part),
                    json!(content),
                    json!(rows.to_string()),
                ],
            )?
            .is_empty()
        {
            return Ok(());
        }
        Err(Failure::bad_request(
            "RDF backfill part failed parity verification",
        ))
    }

    fn index_rdf_assertions(
        &self,
        revision: &str,
        part: usize,
        triples: &[Triple],
    ) -> Result<(), Failure> {
        let rows = assertion_rows(triples.iter());
        self.query(
            "INSERT INTO rdf_assertions(revision,subject,predicate,object,first_part)
             SELECT ?1, value->>0, value->>1, value->>2, ?3 FROM json_each(?2) WHERE true
             ON CONFLICT(revision,subject,predicate,object) DO UPDATE SET first_part=excluded.first_part
             WHERE excluded.first_part<rdf_assertions.first_part",
            &[json!(revision), json!(rows.to_string()), json!(part)],
        )?;
        if self.has_rdf_search()? {
            self.index_rdf_search_entities(revision, triples)?;
        }
        if self.has_rdf_adjacency()?
            && !self
                .query(
                    "SELECT 1 FROM rdf_index_revisions WHERE id=?1 AND adjacency_blocked=0",
                    &[json!(revision)],
                )?
                .is_empty()
        {
            self.assign_rdf_adjacency(revision, triples)?;
        }
        Ok(())
    }

    fn index_rdf_search_entities(&self, revision: &str, triples: &[Triple]) -> Result<(), Failure> {
        use std::collections::{BTreeMap, BTreeSet};
        use tixology_code_search::tokenize::{extract_repo_path, iri_local_name, tokenize_text};

        if triples.is_empty() {
            return Ok(());
        }
        let Some(rev_row) = self
            .query(
                "SELECT destination, source FROM rdf_index_revisions WHERE id=?1",
                &[json!(revision)],
            )?
            .pop()
        else {
            return Ok(());
        };
        let destination = rev_row["destination"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let source = rev_row["source"].as_str().ok_or_else(Failure::internal)?;
        let scope = ancestor_scope(destination);
        let node_prefix = format!("urn:tixology:node:{}:", self.project);

        #[derive(Default)]
        struct Acc {
            entity_kind: String,
            title: String,
            body_parts: BTreeSet<String>,
            aliases: BTreeSet<String>,
            files: BTreeSet<String>,
            required_nodes: BTreeSet<String>,
            evidence: BTreeSet<String>,
        }

        let mut accs: BTreeMap<String, Acc> = BTreeMap::new();
        for triple in triples {
            let oxrdf::NamedOrBlankNode::NamedNode(subject) = &triple.subject else {
                continue;
            };
            let subj = subject.as_str().to_owned();
            let entry = accs.entry(subj.clone()).or_insert_with(|| {
                let mut acc = Acc {
                    entity_kind: "ontology".into(),
                    ..Default::default()
                };
                let local = iri_local_name(&subj);
                acc.aliases.insert(local.to_owned());
                let split = tokenize_text(local);
                if !split.is_empty() {
                    acc.aliases.insert(split);
                }
                acc.aliases.insert(source.to_owned());
                if destination.starts_with("/spec/repository/")
                    || destination.starts_with("/history/repository/")
                {
                    acc.aliases.insert("ontology".into());
                    acc.aliases.insert("repository".into());
                }
                acc
            });

            // Track every local node reference so hidden nodes can gate visibility before scoring.
            for (iri, _) in iris(triple.as_ref()) {
                if let Some(id) = iri.strip_prefix(&node_prefix) {
                    entry.required_nodes.insert(id.to_owned());
                }
            }

            let pred = triple.predicate.as_str();
            let pred_local = iri_local_name(pred);
            match &triple.object {
                oxrdf::Term::NamedNode(node) => {
                    let obj = node.as_str();
                    match pred_local {
                        "type" => {
                            let kind = match iri_local_name(obj) {
                                "Capability" => Some("capability"),
                                "Decision" => Some("decision"),
                                "PullRequest" => Some("pull_request"),
                                "Change" | "Commit" => Some("change"),
                                "Symbol" => Some("symbol"),
                                _ => None,
                            };
                            if let Some(kind) = kind {
                                entry.entity_kind = kind.into();
                            }
                        }
                        "implementedBy" | "verifiedBy" | "evidence" | "url" | "mergeCommit" => {
                            if entry.evidence.len() < 12 {
                                entry.evidence.insert(obj.to_owned());
                            }
                            if let Some(repo_path) = extract_repo_path(obj) {
                                entry.files.insert(repo_path);
                            }
                        }
                        _ => {}
                    }
                }
                oxrdf::Term::Literal(lit) => {
                    let val = lit.value().trim();
                    if val.is_empty() {
                        continue;
                    }
                    match pred_local {
                        "label" if entry.title.is_empty() => {
                            entry.title = clip_bytes(val, 240);
                        }
                        "comment" | "documentation" | "contract" => {
                            entry.body_parts.insert(clip_bytes(val, 512));
                        }
                        "file" | "physicalPath" => {
                            if let Some(repo_path) = extract_repo_path(val) {
                                entry.files.insert(repo_path);
                            }
                        }
                        "component" | "workItem" | "phase" | "signature" | "capabilityLabel" => {
                            entry.aliases.insert(clip_bytes(val, 160));
                            let split = tokenize_text(val);
                            if !split.is_empty() {
                                entry.aliases.insert(clip_bytes(&split, 160));
                            }
                        }
                        _ => {}
                    }
                }
                oxrdf::Term::BlankNode(_) => {}
            }
        }
        if accs.is_empty() {
            return Ok(());
        }

        let subjects: Vec<String> = accs.keys().cloned().collect();
        let existing_rows = self.query(
            "SELECT subject, entity_kind, title, body, aliases, files, required_nodes, evidence
             FROM rdf_search_entities
             WHERE revision=?1 AND subject IN (SELECT value FROM json_each(?2))",
            &[json!(revision), json!(json!(subjects).to_string())],
        )?;
        let mut existing: BTreeMap<String, Value> = BTreeMap::new();
        for row in existing_rows {
            if let Some(subject) = row["subject"].as_str() {
                existing.insert(subject.to_owned(), row);
            }
        }

        let mut upserts = Vec::with_capacity(accs.len());
        for (subject, mut acc) in accs {
            if let Some(prev) = existing.get(&subject) {
                if acc.entity_kind == "ontology"
                    && let Some(prev_kind) = prev["entity_kind"].as_str()
                    && prev_kind != "ontology"
                {
                    acc.entity_kind = prev_kind.to_owned();
                }
                if acc.title.is_empty()
                    && let Some(prev_title) = prev["title"].as_str()
                {
                    acc.title = prev_title.to_owned();
                }
                if let Some(prev_body) = prev["body"].as_str()
                    && !prev_body.is_empty()
                {
                    acc.body_parts.insert(prev_body.to_owned());
                }
                if let Some(prev_aliases) = prev["aliases"].as_str() {
                    for token in prev_aliases.split_whitespace() {
                        acc.aliases.insert(token.to_owned());
                    }
                }
                if let Some(prev_files) = prev["files"].as_str() {
                    if let Ok(parsed) = serde_json::from_str::<Vec<String>>(prev_files) {
                        acc.files.extend(parsed);
                    } else {
                        for item in prev_files.split_whitespace() {
                            acc.files.insert(item.to_owned());
                        }
                    }
                }
                if let Some(prev_req) = prev["required_nodes"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                {
                    acc.required_nodes.extend(prev_req);
                }
                if let Some(prev_ev) = prev["evidence"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                {
                    for item in prev_ev {
                        if acc.evidence.len() < 12 {
                            acc.evidence.insert(item);
                        }
                    }
                }
            }
            if acc.title.is_empty() {
                acc.title = clip_bytes(&tokenize_text(iri_local_name(&subject)), 240);
            }
            let body = clip_bytes(
                &acc.body_parts.into_iter().collect::<Vec<_>>().join(" "),
                1024,
            );
            let aliases = clip_bytes(&acc.aliases.into_iter().collect::<Vec<_>>().join(" "), 512);
            let files = encode_files_json(&acc.files, 128, 8192);
            let req_json = json!(acc.required_nodes.into_iter().collect::<Vec<_>>()).to_string();
            let ev_json = json!(acc.evidence.into_iter().collect::<Vec<_>>()).to_string();
            upserts.push(json!([
                subject,
                acc.entity_kind,
                acc.title,
                body,
                aliases,
                files,
                req_json,
                ev_json,
            ]));
        }

        self.query(
            "INSERT INTO rdf_search_entities(
                 revision, destination, source, subject, entity_kind,
                 title, body, aliases, files, scope, required_nodes, evidence
             )
             SELECT ?1, ?2, ?3,
                    value->>0, value->>1, value->>2, value->>3,
                    value->>4, value->>5, ?4, value->>6, value->>7
             FROM json_each(?5) WHERE true
             ON CONFLICT(revision, subject) DO UPDATE SET
                 entity_kind=excluded.entity_kind,
                 title=excluded.title,
                 body=excluded.body,
                 aliases=excluded.aliases,
                 files=excluded.files,
                 scope=excluded.scope,
                 required_nodes=excluded.required_nodes,
                 evidence=excluded.evidence",
            &[
                json!(revision),
                json!(destination),
                json!(source),
                json!(scope),
                json!(json!(upserts).to_string()),
            ],
        )?;
        Ok(())
    }

    pub(crate) fn rebuild_rdf_search_index(&self) -> Result<(), Failure> {
        if !self.has_rdf_search()? {
            return Ok(());
        }
        self.query("DELETE FROM rdf_search_entities", &[])?;
        let revisions = self.query(
            "SELECT r.id FROM rdf_index_revisions r
             WHERE r.retired=0 AND (
                 r.ready=0 OR EXISTS (
                     SELECT 1 FROM import_graphs g
                     WHERE g.destination=r.destination
                       AND g.source=r.source
                       AND g.version=r.version
                 )
             )",
            &[],
        )?;
        for row in revisions {
            let revision = row["id"].as_str().ok_or_else(Failure::internal)?;
            let mut after = (String::new(), String::new(), String::new());
            loop {
                let batch = self.query(
                    "SELECT subject, predicate, object FROM rdf_assertions
                     WHERE revision=?1 AND (subject, predicate, object)>(?2, ?3, ?4)
                     ORDER BY subject, predicate, object LIMIT 256",
                    &[
                        json!(revision),
                        json!(after.0),
                        json!(after.1),
                        json!(after.2),
                    ],
                )?;
                if batch.is_empty() {
                    break;
                }
                let mut triples = Vec::with_capacity(batch.len());
                for item in &batch {
                    let s = item["subject"].as_str().ok_or_else(Failure::internal)?;
                    let p = item["predicate"].as_str().ok_or_else(Failure::internal)?;
                    let o = item["object"].as_str().ok_or_else(Failure::internal)?;
                    let line = format!("{s} <{p}> {o} .");
                    if let Some(Ok(triple)) =
                        NTriplesParser::new().for_slice(line.as_bytes()).next()
                    {
                        triples.push(triple);
                    }
                    after = (s.to_owned(), p.to_owned(), o.to_owned());
                }
                self.index_rdf_search_entities(revision, &triples)?;
                if batch.len() < 256 {
                    break;
                }
            }
        }
        self.query(
            "INSERT INTO rdf_search_fts(rdf_search_fts) VALUES ('rebuild')",
            &[],
        )?;
        Ok(())
    }

    pub(super) fn has_rdf_search(&self) -> Result<bool, Failure> {
        self.query(
            "SELECT 1 FROM sqlite_schema WHERE name='rdf_search_entities'",
            &[],
        )
        .map(|rows| !rows.is_empty())
    }

    pub(super) fn has_rdf_adjacency(&self) -> Result<bool, Failure> {
        self.query(
            "SELECT 1 FROM sqlite_schema WHERE name='rdf_neighborhood_partitions'",
            &[],
        )
        .map(|rows| !rows.is_empty())
    }

    pub(super) fn prove_archived_rdf_adjacency(
        &self,
        stage: &str,
        part: usize,
        triples: &[Triple],
    ) -> Result<(), Failure> {
        let prefix = format!("urn:tixology:node:{}:", self.project);
        let rows = triples
            .iter()
            .map(|triple| {
                let requirements =
                    adjacency_fingerprint(&prefix, triple).ok_or_else(Failure::internal)?;
                let statement = format!("{:x}", Sha256::digest(triple.to_string()));
                let forward = adjacency_archive_key(&triple.subject.to_string(), &requirements);
                let reverse = match &triple.object {
                    oxrdf::Term::Literal(_) => None,
                    resource => Some(adjacency_archive_key(&resource.to_string(), &requirements)),
                };
                Ok(json!([statement, forward, reverse]))
            })
            .collect::<Result<Vec<_>, Failure>>()?;
        let args = [json!(stage), json!(json!(rows).to_string())];
        if !self
            .query(
                include_str!("rdf_neighborhood_archive_degree_check.sql"),
                &args,
            )?
            .is_empty()
        {
            return Err(adjacency_degree_limit());
        }
        self.query(
            "INSERT INTO rdf_validation_named(stage_id,statement,slice,sides,adjacency_forward,adjacency_reverse)
             SELECT ?1,value->>0,?3,1,value->>1,value->>2 FROM json_each(?2)
             WHERE true ON CONFLICT(stage_id,statement) DO NOTHING",
            &[args[0].clone(),args[1].clone(),json!(part)],
        )?;
        Ok(())
    }

    pub(super) fn assign_rdf_adjacency(
        &self,
        revision: &str,
        triples: &[Triple],
    ) -> Result<(), Failure> {
        let prefix = format!("urn:tixology:node:{}:", self.project);
        let mut jobs = Vec::with_capacity(triples.len());
        for triple in triples {
            let Some(requirements) = adjacency_fingerprint(&prefix, triple) else {
                // Staged bytes can be indexed before validation runs.
                return Ok(());
            };
            jobs.push(json!([
                triple.subject.to_string(),
                triple.predicate.as_str(),
                triple.object.to_string(),
                requirements
            ]));
        }
        let args = [json!(revision), json!(json!(jobs).to_string())];
        if let Some(overflow) = self
            .query(include_str!("rdf_neighborhood_degree_check.sql"), &args)?
            .pop()
        {
            if overflow["staged"] == 1 {
                return Err(adjacency_degree_limit());
            }
            // A retained revision can exceed the D1 limits even when its
            // existing publication and transport indexes are valid.
            self.query(
                "UPDATE rdf_index_revisions SET adjacency_blocked=1 WHERE id=?1",
                &[json!(revision)],
            )?;
            return Ok(());
        }
        self.query(
            "INSERT INTO rdf_neighborhood_partitions(revision,fingerprint,required_count)
             SELECT DISTINCT ?1, value->>3, json_array_length(value->>3)
             FROM json_each(?2) WHERE true
             ON CONFLICT(revision,fingerprint) DO NOTHING",
            &args,
        )?;
        self.query(
            "INSERT INTO rdf_neighborhood_requirements(partition,node_id)
             SELECT DISTINCT partition.id, requirement.value
             FROM json_each(?2) AS item
             CROSS JOIN rdf_neighborhood_partitions AS partition
               ON partition.revision=?1 AND partition.fingerprint=item.value->>3
             CROSS JOIN json_each(partition.fingerprint) AS requirement
             WHERE true ON CONFLICT(partition,node_id) DO NOTHING",
            &args,
        )?;
        // Materialize the batch so SQLite can probe assertions by the full
        // primary key. Duplicate triples always resolve to the same partition.
        self.query(
            "WITH assignments AS MATERIALIZED (
                 SELECT item.value->>0 AS subject,item.value->>1 AS predicate,
                        item.value->>2 AS object,partition.id
                 FROM json_each(?2) AS item
                 CROSS JOIN rdf_neighborhood_partitions AS partition
                   ON partition.revision=?1 AND partition.fingerprint=item.value->>3
             )
             UPDATE rdf_assertions AS assertion SET neighborhood_partition=assignments.id
             FROM assignments
             WHERE assertion.revision=?1 AND assertion.neighborhood_partition IS NULL
               AND assertion.subject=assignments.subject
               AND assertion.predicate=assignments.predicate
               AND assertion.object=assignments.object",
            &args,
        )?;
        self.query(
            "UPDATE rdf_index_revisions
             SET adjacency_ready=NOT EXISTS (
                 SELECT 1 FROM rdf_assertions WHERE revision=?1 AND neighborhood_partition IS NULL
             ) WHERE id=?1 AND adjacency_blocked=0",
            &[json!(revision)],
        )?;
        Ok(())
    }
}

fn adjacency_fingerprint(prefix: &str, triple: &Triple) -> Option<String> {
    let mut references = std::collections::BTreeSet::new();
    for (iri, _) in iris(triple.as_ref()) {
        if iri.starts_with("urn:tixology:node:") {
            references.insert(iri.strip_prefix(prefix)?);
        }
    }
    Some(json!(references).to_string())
}

fn adjacency_archive_key(entity: &str, requirements: &str) -> String {
    let key = json!([entity, requirements]).to_string();
    format!("{:x}", Sha256::digest(key))
}

fn adjacency_degree_limit() -> Failure {
    Failure::new(413, "RDF adjacency partition exceeds its degree limit")
}

fn assertion_rows<'a>(triples: impl Iterator<Item = &'a Triple>) -> Value {
    Value::Array(
        triples
            .map(|triple| {
                json!([
                    triple.subject.to_string(),
                    triple.predicate.as_str(),
                    triple.object.to_string(),
                ])
            })
            .collect(),
    )
}

pub(super) fn parse_rdf_part(content: &str, statements: usize) -> Result<Vec<Triple>, Failure> {
    let triples = NTriplesParser::new()
        .for_slice(content.as_bytes())
        .take(statements + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Failure::bad_request("invalid staged N-Triples part"))?;
    if triples.len() != statements {
        return Err(Failure::bad_request(
            "RDF part statement count does not match manifest",
        ));
    }
    Ok(triples)
}

fn index_charge(bytes: usize, rows: usize) -> usize {
    // Charge for transport, assertion B-trees and SQLite page overhead.
    // Duplicate statements and content sharing do not reduce the reservation.
    bytes * 8 + rows * 512
}

pub(super) fn has_proposal_pins(db: &dyn Db) -> Result<bool, Failure> {
    db.query(
        "SELECT 1 FROM sqlite_schema WHERE name='rdf_proposal_revisions'",
        &[],
    )
    .map(|rows| !rows.is_empty())
    .map_err(|_| Failure::internal())
}

pub(super) fn proposal_index_filter(has_pins: bool) -> &'static str {
    if has_pins {
        "AND NOT EXISTS (SELECT 1 FROM rdf_proposal_revisions
                         WHERE before_revision=rdf_index_revisions.id
                            OR after_revision=rdf_index_revisions.id)"
    } else {
        ""
    }
}

pub(super) fn has_neighborhood_sessions(db: &dyn Db) -> Result<bool, Failure> {
    db.query(
        "SELECT 1 FROM sqlite_schema WHERE name='rdf_neighborhood_sessions'",
        &[],
    )
    .map(|rows| !rows.is_empty())
    .map_err(|_| Failure::internal())
}

pub(super) const UNPINNED_INTAKE_INDEX: &str = "AND NOT EXISTS (
         SELECT 1 FROM rdf_neighborhood_sessions AS session
         CROSS JOIN json_each(session.source_revisions) AS pin
         WHERE session.scope_key GLOB 'intake-v1:*' AND session.expires_at>?1
           AND pin.value=rdf_index_revisions.id
     )";

pub(super) fn sweep_retired_rdf_index(
    db: &dyn Db,
    now: i64,
    only_expired_stages: bool,
) -> Result<(), Failure> {
    let query = |sql: &str, args: &[Value]| db.query(sql, args).map_err(|_| Failure::internal());
    let stage_filter = if only_expired_stages {
        "AND stage_gc=1"
    } else {
        ""
    };
    let unbound = proposal_index_filter(has_proposal_pins(db)?);
    let intake_filter = if has_neighborhood_sessions(db)? {
        UNPINNED_INTAKE_INDEX
    } else {
        ""
    };
    let args = if intake_filter.is_empty() {
        vec![]
    } else {
        vec![json!(now)]
    };
    let Some(row) = query(
        &format!(
             "SELECT id FROM rdf_index_revisions WHERE retired=1 {stage_filter} {unbound} {intake_filter}
                  ORDER BY id LIMIT 1"
        ),
        &args,
    )?
    .pop() else {
        return Ok(());
    };
    let has_search = !query(
        "SELECT 1 FROM sqlite_schema WHERE name='rdf_search_entities'",
        &[],
    )?
    .is_empty();
    let args = [row["id"].clone()];
    // The part trigger can delete at most one content row per reference.
    // One sweep deletes at most 24 + 24 + 24 + 24 + 1 index rows.
    if has_search {
        query(
            "DELETE FROM rdf_search_entities WHERE revision=?1 AND key IN (
                    SELECT key FROM rdf_search_entities WHERE revision=?1
                    ORDER BY key LIMIT 24
                 )",
            &args,
        )?;
    }
    query(
        "DELETE FROM rdf_assertions WHERE revision=?1 AND (subject,predicate,object) IN (
                SELECT subject,predicate,object FROM rdf_assertions WHERE revision=?1
                ORDER BY subject,predicate,object LIMIT 24
             )",
        &args,
    )?;
    query(
        "DELETE FROM rdf_index_parts WHERE revision=?1 AND part IN (
                SELECT part FROM rdf_index_parts WHERE revision=?1 ORDER BY part LIMIT 24
             )",
        &args,
    )?;
    let no_search = if has_search {
        "AND NOT EXISTS (SELECT 1 FROM rdf_search_entities WHERE revision=?1)"
    } else {
        ""
    };
    query(
        &format!(
            "DELETE FROM rdf_index_revisions WHERE id=?1
                {no_search}
                AND NOT EXISTS (SELECT 1 FROM rdf_index_parts WHERE revision=?1)
                AND NOT EXISTS (SELECT 1 FROM rdf_assertions WHERE revision=?1)"
        ),
        &args,
    )?;
    Ok(())
}

fn ancestor_scope(destination: &str) -> String {
    let mut parts = Vec::new();
    let bytes = destination.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'/' && idx > 0 {
            parts.push(crate::search::hex_path(&destination[..=idx]));
        }
    }
    if parts.is_empty() {
        parts.push(crate::search::hex_path(destination));
    }
    parts.join(" ")
}

fn encode_files_json(
    files: &std::collections::BTreeSet<String>,
    max_entries: usize,
    max_bytes: usize,
) -> String {
    let mut kept = Vec::new();
    let mut used = 2usize; // "[]"
    for file in files.iter().take(max_entries) {
        let Ok(encoded) = serde_json::to_string(file) else {
            continue;
        };
        let extra = encoded.len() + usize::from(!kept.is_empty());
        if used + extra > max_bytes {
            break;
        }
        used += extra;
        kept.push(file.as_str());
    }
    json!(kept).to_string()
}

fn clip_bytes(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    text[..text.floor_char_boundary(max_bytes)].to_owned()
}

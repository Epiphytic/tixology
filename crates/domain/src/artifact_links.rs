//! Typed artifact links are served by trusted host coordination across project stores.
use std::future::Future;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation, Reply, Request,
    authority::{READ, WRITE},
    forest::{self, UpdateNode},
    validate_id,
};

const PREFIX: &str = "/_artifact-links";
const MAX_LINKS: i64 = 64;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    source_project: String,
    artifact: String,
    relation: Relation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphIntent {
    artifact_link: Intent,
    graph: Graph,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    destination: String,
    graph_source: String,
    graph_version: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Relation {
    References,
    Cites,
    TrackedAs,
    RelatedTo,
}

#[derive(Deserialize)]
struct Link {
    source_project: String,
    artifact: String,
}

pub struct Step {
    pub project: String,
    pub method: &'static str,
    pub route: String,
    pub body: Vec<u8>,
}

impl Step {
    fn new(project: &str, method: &'static str, route: String) -> Self {
        Self {
            project: project.into(),
            method,
            route,
            body: Vec::new(),
        }
    }

    pub fn request(self, caller: &Request) -> Request {
        Request {
            method: self.method.into(),
            route: self.route,
            body: self.body,
            principal: caller.principal.clone(),
            event_id: caller.event_id.clone(),
            valid_until: caller.valid_until,
            now: caller.now,
            operator: caller.operator.clone(),
        }
    }
}

fn hidden() -> Failure {
    Failure::new(404, "artifact or link not found")
}

pub fn private_route(path: &str) -> bool {
    path == PREFIX || path.starts_with("/_artifact-links/") || path.starts_with("/_artifact-links?")
}

pub fn route(path: &str) -> bool {
    let parts: Vec<_> = path.split('/').collect();
    matches!(
        parts.as_slice(),
        ["", "nodes", _, "artifact-links", _]
            | ["", "artifacts", _, "reverse-links", _]
            | ["", "ontology-artifact-links", _]
    )
}

fn validate_source(project: &str, artifact: &str) -> Result<(), Failure> {
    validate_id(project)?;
    if !crate::workspace_artifacts::id_valid(artifact) {
        return Err(hidden());
    }
    Ok(())
}

async fn source<F, Fut>(
    dispatch: &mut F,
    project: &str,
    artifact: &str,
    linking: bool,
) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    validate_source(project, artifact)?;
    let step = Step::new(
        project,
        "GET",
        format!(
            "{PREFIX}/source/{artifact}/{}",
            if linking { "link" } else { "read" }
        ),
    );
    dispatch(step).await.map_err(|failure| {
        if matches!(failure.status, 403 | 404) {
            hidden()
        } else {
            failure
        }
    })
}

/// Calls authenticated internal project operations using the original signer.
/// The only durable write is in the destination transaction. Source authorization
/// is read live and is checked again before resolving a stored reference.
pub async fn coordinate<F, Fut>(
    request: &Request,
    destination: &str,
    mut dispatch: F,
) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let parts: Vec<_> = request.route.split('/').collect();
    match (request.method.as_str(), parts.as_slice()) {
        (method @ ("PUT" | "GET" | "DELETE"), ["", "nodes", node, "artifact-links", id]) => {
            validate_id(node)?;
            coordinate_link(request, destination, method, id, Some(node), &mut dispatch).await
        }
        (method @ ("PUT" | "GET" | "DELETE"), ["", "ontology-artifact-links", id]) => {
            coordinate_link(request, destination, method, id, None, &mut dispatch).await
        }
        ("GET", ["", "artifacts", artifact, "reverse-links", target]) => {
            validate_id(target)?;
            source(&mut dispatch, destination, artifact, false).await?;
            dispatch(Step::new(
                target,
                "GET",
                format!("{PREFIX}/reverse/{destination}/{artifact}"),
            ))
            .await
            .or_else(|failure| {
                if matches!(failure.status, 403 | 404) {
                    Ok(Reply {
                        status: 200,
                        body: json!({"links": []}),
                    })
                } else {
                    Err(failure)
                }
            })
        }
        _ => Err(hidden()),
    }
}

async fn coordinate_link<F, Fut>(
    request: &Request,
    destination: &str,
    method: &str,
    id: &str,
    node: Option<&str>,
    dispatch: &mut F,
) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    validate_id(id)?;
    let internal = match node {
        Some(node) => format!("{PREFIX}/node/{node}/{id}"),
        None => format!("{PREFIX}/graph/{id}"),
    };
    if method == "PUT" {
        let invalid = |_| Failure::bad_request("invalid artifact link intent");
        let intent: Intent = if node.is_some() {
            serde_json::from_slice(&request.body).map_err(invalid)?
        } else {
            serde_json::from_slice::<GraphIntent>(&request.body)
                .map_err(invalid)?
                .artifact_link
        };
        source(dispatch, &intent.source_project, &intent.artifact, true).await?;
        let mut write = Step::new(destination, "PUT", internal);
        write.body = request.body.clone();
        return dispatch(write).await;
    }
    if !request.body.is_empty() {
        return Err(Failure::bad_request("unexpected link request body"));
    }
    let lookup = dispatch(Step::new(destination, "GET", internal.clone())).await?;
    let link: Link =
        serde_json::from_value(lookup.body.clone()).map_err(|_| Failure::internal())?;
    let metadata = source(
        dispatch,
        &link.source_project,
        &link.artifact,
        method == "DELETE",
    )
    .await?;
    if method == "DELETE" {
        dispatch(Step::new(destination, "DELETE", internal)).await
    } else if lookup.body["detached"] == 0 {
        Ok(Reply {
            status: 200,
            body: json!({"link": lookup.body, "artifact": metadata.body}),
        })
    } else {
        Err(hidden())
    }
}

fn graph_visible(op: &Operation<'_>, graph: &Graph, write: bool) -> Result<bool, Failure> {
    crate::imports::validate_binding(&graph.destination, &graph.graph_source)?;
    let tree = forest::tree(&graph.destination);
    if !op.permitted(tree, &graph.destination, READ)? {
        return Ok(false);
    }
    if write && (tree == "history" || !op.permitted(tree, &graph.destination, WRITE)?) {
        return Err(Failure::forbidden());
    }
    let parts = op.query(
        "SELECT revision.parts,content.turtle FROM rdf_index_revisions revision
         LEFT JOIN rdf_index_parts part ON part.revision=revision.id
         LEFT JOIN rdf_part_content content ON content.digest=part.digest
         WHERE revision.destination=?1 AND revision.source=?2 AND revision.version=?3
           AND revision.ready=1 ORDER BY part.part",
        &[
            json!(graph.destination),
            json!(graph.graph_source),
            json!(graph.graph_version),
        ],
    )?;
    let Some(count) = parts.first().and_then(|row| row["parts"].as_u64()) else {
        let inline = op.query(
            "SELECT document FROM import_graphs WHERE destination=?1 AND source=?2 AND version=?3 AND staged=0",
            &[json!(graph.destination),json!(graph.graph_source),json!(graph.graph_version)],
        )?.pop();
        return match inline.as_ref().and_then(|row| row["document"].as_str()) {
            Some(document) => Ok(op.visible_rdf_snapshot(document)? == document),
            None => Ok(false),
        };
    };
    if count == 0 {
        return Ok(true);
    }
    if parts.len() as u64 != count {
        return Err(Failure::internal());
    }
    for part in parts {
        let turtle = part["turtle"].as_str().ok_or_else(Failure::internal)?;
        if op.visible_rdf_part(turtle)? != turtle {
            return Ok(false);
        }
    }
    Ok(true)
}

fn graph_record(op: &Operation<'_>, id: &str) -> Result<Option<Value>, Failure> {
    Ok(op.query(
        "SELECT id,destination,graph_source,graph_version,source_project,artifact,relation,owner,detached
         FROM graph_artifact_links WHERE id=?1",
        &[json!(id)],
    )?.pop())
}

fn record_graph(row: &Value) -> Result<Graph, Failure> {
    Ok(Graph {
        destination: row["destination"]
            .as_str()
            .ok_or_else(Failure::internal)?
            .into(),
        graph_source: row["graph_source"]
            .as_str()
            .ok_or_else(Failure::internal)?
            .into(),
        graph_version: row["graph_version"]
            .as_i64()
            .ok_or_else(Failure::internal)?,
    })
}

fn graph_link(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let stored = graph_record(op, id)?;
    if op.req.method == "PUT" {
        let input: GraphIntent = op.parse()?;
        let graph = input.graph;
        let intent = input.artifact_link;
        validate_source(&intent.source_project, &intent.artifact)?;
        if !graph_visible(op, &graph, true)? {
            return Err(hidden());
        }
        let relation = serde_json::to_value(&intent.relation).map_err(|_| Failure::internal())?;
        if let Some(stored) = stored {
            if !graph_visible(op, &record_graph(&stored)?, false)? {
                return Err(hidden());
            }
            if stored["destination"] != graph.destination
                || stored["graph_source"] != graph.graph_source
                || stored["graph_version"] != graph.graph_version
                || stored["source_project"] != intent.source_project
                || stored["artifact"] != intent.artifact
                || stored["relation"] != relation
                || stored["detached"] != 0
            {
                return Err(Failure::new(409, "artifact link ID already used"));
            }
            return Ok(Reply {
                status: 200,
                body: stored,
            });
        }
        op.consume_event()?;
        let added = op.query(
            "INSERT INTO graph_artifact_links
               (id,destination,graph_source,graph_version,source_project,artifact,relation,owner)
             SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE (SELECT count(*) FROM graph_artifact_links
                WHERE destination=?2 AND graph_source=?3 AND graph_version=?4)<?9
             RETURNING id,destination,graph_source,graph_version,source_project,artifact,relation,owner,detached",
            &[json!(id),json!(graph.destination),json!(graph.graph_source),json!(graph.graph_version),
              json!(intent.source_project),json!(intent.artifact),relation,json!(op.req.principal),json!(MAX_LINKS)],
        )?.pop().ok_or_else(|| Failure::new(409, "artifact link inventory is full"))?;
        return Ok(Reply {
            status: 201,
            body: added,
        });
    }
    let mut stored = stored.ok_or_else(hidden)?;
    let deleting = op.req.method == "DELETE";
    if !graph_visible(op, &record_graph(&stored)?, deleting)? {
        return Err(hidden());
    }
    if deleting && stored["detached"] == 0 {
        op.consume_event()?;
        op.query(
            "UPDATE graph_artifact_links SET detached=1 WHERE id=?1",
            &[json!(id)],
        )?;
        stored["detached"] = json!(1);
    }
    Ok(Reply {
        status: 200,
        body: stored,
    })
}

fn lookup(op: &Operation<'_>, node: &str, id: &str) -> Result<Option<Value>, Failure> {
    Ok(op
        .query(
            "SELECT node,id,source_project,artifact,relation,owner,node_version,detached
         FROM artifact_links WHERE node=?1 AND id=?2",
            &[json!(node), json!(id)],
        )?
        .pop())
}

fn node_write(op: &Operation<'_>, node: &str) -> Result<i64, Failure> {
    let current = op.load_node(node)?;
    let tree = forest::tree(&current.path);
    if tree == "history"
        || !op.permitted(tree, &current.path, READ)?
        || !op.permitted(tree, &current.path, WRITE)?
    {
        return Err(op.denied_node_mutation(&current.path)?);
    }
    let version = current.version;
    let result = op.write_validated_node(
        node,
        UpdateNode {
            title: None,
            document: None,
            expected_version: version,
            priority: None,
            revision: None,
            lease_token: None,
            task_id: None,
        },
        current,
    )?;
    result["version"].as_i64().ok_or_else(Failure::internal)
}

fn mutate(op: &Operation<'_>, node: &str, id: &str) -> Result<Reply, Failure> {
    let current = op.load_node(node)?;
    let tree = forest::tree(&current.path);
    if tree == "history"
        || !op.permitted(tree, &current.path, READ)?
        || !op.permitted(tree, &current.path, WRITE)?
    {
        return Err(op.denied_node_mutation(&current.path)?);
    }
    let existing = lookup(op, node, id)?;
    let status = match op.req.method.as_str() {
        "PUT" => {
            let input: Intent = op.parse()?;
            validate_source(&input.source_project, &input.artifact)?;
            let relation =
                serde_json::to_value(&input.relation).map_err(|_| Failure::internal())?;
            if let Some(existing) = existing {
                if existing["source_project"] != input.source_project
                    || existing["artifact"] != input.artifact
                    || existing["relation"] != relation
                    || existing["detached"] != 0
                {
                    return Err(Failure::new(409, "artifact link ID already used"));
                }
                return Ok(Reply {
                    status: 200,
                    body: existing,
                });
            }
            let count = op.query(
                "SELECT count(*) AS total FROM artifact_links WHERE node=?1",
                &[json!(node)],
            )?;
            if count
                .first()
                .and_then(|row| row["total"].as_i64())
                .ok_or_else(Failure::internal)?
                >= MAX_LINKS
            {
                return Err(Failure::new(409, "artifact link inventory is full"));
            }
            op.consume_event()?;
            let version = node_write(op, node)?;
            op.query(
                "INSERT INTO artifact_links (node,id,source_project,artifact,relation,owner,node_version)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)",
                &[json!(node),json!(id),json!(input.source_project),json!(input.artifact),
                  relation,json!(op.req.principal),json!(version)],
            )?;
            201
        }
        "DELETE" => {
            let existing = existing.ok_or_else(hidden)?;
            if existing["detached"] == 1 {
                return Ok(Reply {
                    status: 200,
                    body: existing,
                });
            }
            op.consume_event()?;
            node_write(op, node)?;
            op.query(
                "UPDATE artifact_links SET detached=1 WHERE node=?1 AND id=?2",
                &[json!(node), json!(id)],
            )?;
            200
        }
        _ => return Err(hidden()),
    };
    Ok(Reply {
        status,
        body: lookup(op, node, id)?.ok_or_else(Failure::internal)?,
    })
}

pub(super) fn local(op: &Operation<'_>, parts: &[&str]) -> Result<Reply, Failure> {
    if op.req.now > op.req.valid_until {
        return Err(Failure::new(401, "authentication event expired"));
    }
    match (op.req.method.as_str(), parts) {
        (
            "GET",
            [
                "_artifact-links",
                "source",
                artifact,
                mode @ ("read" | "link"),
            ],
        ) => crate::workspace_artifacts::link_metadata(op, artifact, *mode == "link"),
        ("GET", ["_artifact-links", "node", node, id]) => {
            op.get_node(node)?;
            Ok(Reply {
                status: 200,
                body: lookup(op, node, id)?.ok_or_else(hidden)?,
            })
        }
        ("PUT" | "DELETE", ["_artifact-links", "node", node, id]) => mutate(op, node, id),
        ("GET" | "PUT" | "DELETE", ["_artifact-links", "graph", id]) => graph_link(op, id),
        ("GET", ["_artifact-links", "reverse", project, artifact]) => {
            let mut links = Vec::new();
            for row in op.query(
                "SELECT a.node,a.id,a.relation,a.node_version,n.path FROM artifact_links a
                 JOIN nodes n ON n.id=a.node WHERE a.source_project=?1 AND a.artifact=?2 AND a.detached=0
                 ORDER BY a.node,a.id LIMIT 257",
                &[json!(project),json!(artifact)],
            )? {
                let path = row["path"].as_str().ok_or_else(Failure::internal)?;
                if op.permitted(forest::tree(path),path,READ)? {
                    links.push(json!({"node":row["node"],"id":row["id"],"relation":row["relation"],"node_version":row["node_version"]}));
                }
            }
            for row in op.query(
                "SELECT id,destination,graph_source,graph_version,relation FROM graph_artifact_links
                 WHERE source_project=?1 AND artifact=?2 AND detached=0 ORDER BY id LIMIT 257",
                &[json!(project),json!(artifact)],
            )? {
                if graph_visible(op, &record_graph(&row)?, false)? {
                    links.push(row);
                }
            }
            Ok(Reply {
                status: 200,
                body: json!({"links":links}),
            })
        }
        _ => Err(hidden()),
    }
}

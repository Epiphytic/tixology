//! Typed artifact links are served by trusted host coordination across project stores.
use std::{collections::HashMap, future::Future};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Failure, Operation, Reply, Request,
    authority::{READ, WRITE},
    forest::{self, StoredNode, UpdateNode},
    validate_id,
};

mod holds;

const PREFIX: &str = "/_artifact-links";
const MAX_LINKS: i64 = 64;
const REVERSE_PAGE: usize = 100;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    source_project: String,
    artifact: String,
    relation: Relation,
    revision: Option<i64>,
    lease_token: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkFence {
    revision: Option<i64>,
    lease_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphIntent {
    artifact_link: Intent,
    graph: Graph,
}

#[derive(Clone, Eq, Hash, PartialEq, Deserialize, Serialize)]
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

pub(super) fn source_held(op: &Operation<'_>, artifact: &str) -> Result<bool, Failure> {
    Ok(!op
        .query(
            "SELECT 1 FROM artifact_source_holds WHERE artifact=?1 AND state!='released'
         UNION ALL SELECT 1 FROM artifact_legacy_holds WHERE artifact=?1 LIMIT 1",
            &[json!(artifact)],
        )?
        .is_empty())
}

fn hidden() -> Failure {
    Failure::new(404, "artifact or link not found")
}

pub fn private_route(path: &str) -> bool {
    path == PREFIX || path.starts_with("/_artifact-links/") || path.starts_with("/_artifact-links?")
}

pub fn retention_read(method: &str, route: &str) -> bool {
    method == "GET"
        && route
            .strip_prefix("/artifact-retention/")
            .is_some_and(crate::workspace_artifacts::id_valid)
}

pub fn route(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or_default();
    let parts: Vec<_> = path.split('/').collect();
    matches!(
        parts.as_slice(),
        ["", "nodes", _, "artifact-links"]
            | ["", "ontology-artifact-links"]
            | ["", "nodes", _, "artifact-links", _]
            | ["", "artifacts", _, "reverse-links", _]
            | ["", "ontology-artifact-links", _]
            | ["", "nodes", _, "artifact-links", _, "reconcile"]
            | ["", "ontology-artifact-links", _, "reconcile"]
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

/// Calls authenticated internal project operations with the original signer.
pub async fn coordinate<F, Fut>(
    request: &Request,
    destination: &str,
    mut dispatch: F,
) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    if retention_read(&request.method, &request.route) {
        return retention_preview(destination, &request.route, &mut dispatch).await;
    }
    let (path, query) = request
        .route
        .split_once('?')
        .unwrap_or((&request.route, ""));
    let parts: Vec<_> = path.split('/').collect();
    match (request.method.as_str(), parts.as_slice()) {
        ("GET", ["", "nodes", node, "artifact-links"]) => {
            validate_id(node)?;
            list_links(&mut dispatch, destination, Some(node), query).await
        }
        ("GET", ["", "ontology-artifact-links"]) => {
            list_links(&mut dispatch, destination, None, query).await
        }
        (method @ ("PUT" | "GET" | "DELETE"), ["", "nodes", node, "artifact-links", id])
            if query.is_empty() =>
        {
            validate_id(node)?;
            coordinate_link(request, destination, method, id, Some(node), &mut dispatch).await
        }
        (method @ ("PUT" | "GET" | "DELETE"), ["", "ontology-artifact-links", id])
            if query.is_empty() =>
        {
            coordinate_link(request, destination, method, id, None, &mut dispatch).await
        }
        ("POST", ["", "nodes", node, "artifact-links", id, "reconcile"]) if query.is_empty() => {
            validate_id(node)?;
            coordinate_link(request, destination, "POST", id, Some(node), &mut dispatch).await
        }
        ("POST", ["", "ontology-artifact-links", id, "reconcile"]) if query.is_empty() => {
            coordinate_link(request, destination, "POST", id, None, &mut dispatch).await
        }
        ("GET", ["", "artifacts", artifact, "reverse-links", target]) => {
            validate_id(target)?;
            let cursor = if query.is_empty() {
                String::new()
            } else {
                let value = query.strip_prefix("after=").ok_or_else(invalid_cursor)?;
                decode_cursor(value)?;
                format!("/{value}")
            };
            source(&mut dispatch, destination, artifact, false).await?;
            dispatch(Step::new(
                target,
                "GET",
                format!("{PREFIX}/reverse/{destination}/{artifact}{cursor}"),
            ))
            .await
            .or_else(|failure| {
                if matches!(failure.status, 403 | 404) {
                    Ok(Reply {
                        status: 200,
                        body: json!({"links": [], "after": null}),
                    })
                } else {
                    Err(failure)
                }
            })
        }
        _ => Err(hidden()),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListTarget {
    node: Option<String>,
    graph: Option<Graph>,
}

async fn list_links<F, Fut>(
    dispatch: &mut F,
    destination: &str,
    node: Option<&str>,
    query: &str,
) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let bad = || Failure::bad_request("invalid artifact link page");
    let mut params = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if params.insert(key, value).is_some() {
            return Err(bad());
        }
    }
    let after = params
        .remove("after")
        .map(|cursor| {
            if cursor.len() > 512 {
                return Err(bad());
            }
            let bytes = URL_SAFE_NO_PAD
                .decode(cursor.as_bytes())
                .map_err(|_| bad())?;
            let id = String::from_utf8(bytes).map_err(|_| bad())?;
            validate_id(&id)?;
            Ok(id)
        })
        .transpose()?;
    let graph = if node.is_none() {
        let graph = Graph {
            destination: params.remove("destination").ok_or_else(bad)?.into_owned(),
            graph_source: params.remove("graph_source").ok_or_else(bad)?.into_owned(),
            graph_version: params
                .remove("graph_version")
                .and_then(|value| value.parse().ok())
                .filter(|v| *v > 0)
                .ok_or_else(bad)?,
        };
        crate::imports::validate_binding(&graph.destination, &graph.graph_source)?;
        Some(graph)
    } else {
        None
    };
    if !params.is_empty() {
        return Err(bad());
    }
    let target = ListTarget {
        node: node.map(str::to_owned),
        graph,
    };
    let route = format!(
        "{PREFIX}/list/{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&target).map_err(|_| Failure::internal())?)
    );
    let rows = dispatch(Step::new(destination, "GET", route.clone()))
        .await?
        .body;
    let mut links = Vec::new();
    let mut cached = HashMap::new();
    for row in rows.as_array().ok_or_else(Failure::internal)? {
        let id = row["id"].as_str().ok_or_else(Failure::internal)?;
        if after.as_deref().is_some_and(|after| id <= after) {
            continue;
        }
        let link: Link = serde_json::from_value(row.clone()).map_err(|_| Failure::internal())?;
        let key = (link.source_project, link.artifact);
        let artifact = if let Some(known) = cached.get(&key) {
            known
        } else {
            let metadata = match source(dispatch, &key.0, &key.1, false).await {
                Ok(reply) => Some(reply.body),
                Err(failure)
                    if matches!(failure.status, 403 | 404 | 410)
                        || crate::workspace_retirement::is_provisional_lock(&failure) =>
                {
                    None
                }
                Err(failure) => return Err(failure),
            };
            cached.entry(key).or_insert(metadata)
        };
        if let Some(artifact) = artifact {
            links.push(json!({"link":row,"artifact":artifact}));
            if links.len() == 17 {
                break;
            }
        }
    }
    if dispatch(Step::new(destination, "GET", route)).await?.body != rows {
        return Err(Failure::new(409, "attachment list changed; retry"));
    }
    let after = if links.len() == 17 {
        links.pop();
        Some(
            URL_SAFE_NO_PAD.encode(
                links[15]["link"]["id"]
                    .as_str()
                    .ok_or_else(Failure::internal)?,
            ),
        )
    } else {
        None
    };
    Ok(Reply {
        status: 200,
        body: json!({"links":links,"after":after}),
    })
}

fn list_destination(op: &Operation<'_>, encoded: &str) -> Result<Reply, Failure> {
    // JSON can double the bytes of an import source before base64 encoding.
    if encoded.len() > 8192 {
        return Err(hidden());
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| hidden())?;
    let target: ListTarget = serde_json::from_slice(&bytes).map_err(|_| hidden())?;
    let rows = match (target.node, target.graph) {
        (Some(node), None) => {
            op.get_node(&node)?;
            op.query(
                "SELECT node,id,source_project,artifact,relation,owner,node_version,work_revision,detached
                 FROM artifact_links WHERE node=?1 AND detached=0 ORDER BY id LIMIT 64",
                &[json!(node)],
            )?
        }
        (None, Some(graph)) => {
            if graph_access(op, &graph, false)? != GraphAccess::Readable {
                return Err(hidden());
            }
            op.query(
                "SELECT id,destination,graph_source,graph_version,source_project,artifact,relation,owner,detached
                 FROM graph_artifact_links WHERE destination=?1 AND graph_source=?2 AND graph_version=?3
                 AND detached=0 ORDER BY id LIMIT 64",
                &[json!(graph.destination),json!(graph.graph_source),json!(graph.graph_version)],
            )?
        }
        _ => return Err(hidden()),
    };
    Ok(Reply {
        status: 200,
        body: json!(rows),
    })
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
    let key = holds::key(node, id);
    if method == "POST" {
        let mut step = Step::new(destination, "POST", format!("{internal}/reconcile"));
        step.body = request.body.clone();
        let reply = dispatch(step).await?;
        let (intent, _) = parse_target(&request.body, node)?;
        settle(
            dispatch,
            destination,
            &key,
            &intent.source_project,
            &intent.artifact,
        )
        .await?;
        return Ok(reply);
    }
    if method == "PUT" {
        let (intent, _) = parse_target(&request.body, node)?;
        source(dispatch, &intent.source_project, &intent.artifact, true).await?;
        let mut preflight = Step::new(destination, "POST", format!("{internal}/prepare"));
        preflight.body = request.body.clone();
        dispatch(preflight).await?;
        validate_source(&intent.source_project, &intent.artifact)?;
        let hold = holds::Identity {
            artifact: intent.artifact.clone(),
            destination: destination.into(),
            key: key.clone(),
        };
        dispatch(hold.step(&intent.source_project, "reserve")?)
            .await
            .map_err(|failure| {
                if matches!(failure.status, 403 | 404) {
                    hidden()
                } else {
                    failure
                }
            })?;
        let mut write = Step::new(destination, "PUT", internal);
        write.body = request.body.clone();
        let reply = dispatch(write).await?;
        let _ = settle(
            dispatch,
            destination,
            &key,
            &intent.source_project,
            &intent.artifact,
        )
        .await;
        return Ok(reply);
    }
    if !request.body.is_empty() && (method != "DELETE" || node.is_none()) {
        return Err(Failure::bad_request("unexpected link request body"));
    }
    if method == "DELETE" {
        let mut write = Step::new(destination, "DELETE", internal);
        write.body = request.body.clone();
        let mut reply = dispatch(write).await?;
        let address = reply
            .body
            .as_object_mut()
            .and_then(|value| value.remove("_release"));
        if let Some(address) = address {
            let link: Link = serde_json::from_value(address).map_err(|_| Failure::internal())?;
            let _ = settle(
                dispatch,
                destination,
                &key,
                &link.source_project,
                &link.artifact,
            )
            .await;
        }
        reply.body = json!({"id":id,"detached":reply.body["detached"]});
        return Ok(reply);
    }
    let lookup = dispatch(Step::new(destination, "GET", internal)).await?;
    let link: Link =
        serde_json::from_value(lookup.body.clone()).map_err(|_| Failure::internal())?;
    let metadata = source(dispatch, &link.source_project, &link.artifact, false).await?;
    if lookup.body["detached"] == 0 {
        Ok(Reply {
            status: 200,
            body: json!({"link": lookup.body, "artifact": metadata.body}),
        })
    } else {
        Err(hidden())
    }
}

async fn settle<F, Fut>(
    dispatch: &mut F,
    destination: &str,
    key: &str,
    source_project: &str,
    artifact: &str,
) -> Result<(), Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let route = format!("{PREFIX}/outbox/{key}");
    let mut lookup = Step::new(destination, "POST", route.clone());
    lookup.body = serde_json::to_vec(&holds::Message {
        source_project: source_project.into(),
        artifact: artifact.into(),
        state: String::new(),
    })
    .map_err(|_| Failure::internal())?;
    let pending = dispatch(lookup).await?.body;
    if !pending.is_null() {
        let item: holds::Message =
            serde_json::from_value(pending).map_err(|_| Failure::internal())?;
        let hold = holds::Identity {
            artifact: item.artifact.clone(),
            destination: destination.into(),
            key: key.into(),
        };
        dispatch(hold.step(&item.source_project, &item.state)?).await?;
        let mut ack = Step::new(destination, "PUT", route);
        ack.body = serde_json::to_vec(&item).map_err(|_| Failure::internal())?;
        dispatch(ack).await?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GraphAccess {
    Readable,
    Retired,
    Hidden,
}

fn graph_access(op: &Operation<'_>, graph: &Graph, write: bool) -> Result<GraphAccess, Failure> {
    crate::imports::validate_binding(&graph.destination, &graph.graph_source)?;
    let tree = forest::tree(&graph.destination);
    if !op.permitted(tree, &graph.destination, READ)? {
        return Ok(GraphAccess::Hidden);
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
        let versions = op.query(
            "SELECT document, staged FROM import_graphs WHERE destination=?1 AND source=?2 AND version=?3
             UNION ALL SELECT NULL, 1 FROM rdf_publications WHERE destination=?1 AND source=?2 AND version=?3
             LIMIT 1",
            &[json!(graph.destination),json!(graph.graph_source),json!(graph.graph_version)],
        )?;
        return match versions.first() {
            Some(row) if row["staged"] == 0 => {
                let document = row["document"].as_str().ok_or_else(Failure::internal)?;
                Ok(if op.visible_rdf_snapshot(document)? == document {
                    GraphAccess::Readable
                } else {
                    GraphAccess::Hidden
                })
            }
            Some(_) => Ok(GraphAccess::Hidden),
            None => Ok(GraphAccess::Retired),
        };
    };
    if count == 0 {
        return Ok(GraphAccess::Readable);
    }
    if parts.len() as u64 != count {
        return Err(Failure::internal());
    }
    for part in parts {
        let turtle = part["turtle"].as_str().ok_or_else(Failure::internal)?;
        if op.visible_rdf_part(turtle)? != turtle {
            return Ok(GraphAccess::Hidden);
        }
    }
    Ok(GraphAccess::Readable)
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

fn graph_link(op: &Operation<'_>, id: &str, for_detach: bool) -> Result<Reply, Failure> {
    let stored = graph_record(op, id)?;
    if op.req.method == "PUT" {
        let input: GraphIntent = op.parse()?;
        let graph = input.graph;
        let intent = input.artifact_link;
        validate_source(&intent.source_project, &intent.artifact)?;
        if intent.revision.is_some() || intent.lease_token.is_some() {
            return Err(Failure::bad_request(
                "ontology links do not accept a task lease",
            ));
        }
        let access = graph_access(op, &graph, true)?;
        if access == GraphAccess::Hidden {
            return Err(hidden());
        }
        let relation = serde_json::to_value(&intent.relation).map_err(|_| Failure::internal())?;
        if let Some(mut stored) = stored {
            let stored_graph = record_graph(&stored)?;
            if stored_graph != graph
                && graph_access(op, &stored_graph, false)? != GraphAccess::Readable
            {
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
                return Err(if access == GraphAccess::Retired {
                    hidden()
                } else {
                    Failure::new(409, "artifact link ID already used")
                });
            }
            if access == GraphAccess::Retired {
                stored
                    .as_object_mut()
                    .ok_or_else(Failure::internal)?
                    .remove("owner");
            }
            return Ok(Reply {
                status: 200,
                body: stored,
            });
        }
        if access != GraphAccess::Readable {
            return Err(hidden());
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
    let access = graph_access(op, &record_graph(&stored)?, deleting || for_detach)?;
    if access == GraphAccess::Hidden || (access == GraphAccess::Retired && !deleting && !for_detach)
    {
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
    let body = if deleting {
        json!({"id": id, "detached": stored["detached"]})
    } else {
        stored
    };
    Ok(Reply { status: 200, body })
}

fn lookup(op: &Operation<'_>, node: &str, id: &str) -> Result<Option<Value>, Failure> {
    Ok(op
        .query(
            "SELECT node,id,source_project,artifact,relation,owner,node_version,work_revision,detached
         FROM artifact_links WHERE node=?1 AND id=?2",
            &[json!(node), json!(id)],
        )?
        .pop())
}

fn node_write(
    op: &Operation<'_>,
    current: StoredNode,
    revision: Option<i64>,
    token: Option<&str>,
) -> Result<(i64, Option<i64>), Failure> {
    let result = match (revision, token) {
        (Some(revision), Some(token)) if forest::tree(&current.path) == "task" && revision > 0 => {
            if op.detached_review_blocks_claim(&current.id)? {
                return Err(Failure::new(
                    409,
                    "task revision is held for detached review",
                ));
            }
            // Verify the holder explicitly. The general revision path also
            // supports non-holder proposals, which cannot publish this link.
            op.check_lease(&current.id, token)?;
            op.revise_claimed_content(&current, Some(revision), Some(token), |_| Ok(()))?
        }
        (None, None) => {
            let id = current.id.clone();
            let version = current.version;
            op.write_validated_node(
                &id,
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
            )?
        }
        _ => {
            return Err(Failure::bad_request(
                "supply the task revision and current lease token together",
            ));
        }
    };
    Ok((
        result["version"].as_i64().ok_or_else(Failure::internal)?,
        result["revision"].as_i64().filter(|_| revision.is_some()),
    ))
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
            let (version, work_revision) =
                node_write(op, current, input.revision, input.lease_token.as_deref())?;
            op.query(
                "INSERT INTO artifact_links (node,id,source_project,artifact,relation,owner,node_version,work_revision)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                &[json!(node),json!(id),json!(input.source_project),json!(input.artifact),
                  relation,json!(op.req.principal),json!(version),json!(work_revision)],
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
            let fence = if op.req.body.is_empty() {
                WorkFence::default()
            } else {
                op.parse()?
            };
            op.consume_event()?;
            node_write(op, current, fence.revision, fence.lease_token.as_deref())?;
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

fn parse_target(body: &[u8], node: Option<&str>) -> Result<(Intent, Option<Graph>), Failure> {
    let invalid = |_| Failure::bad_request("invalid artifact link intent");
    match node {
        Some(_) => Ok((serde_json::from_slice(body).map_err(invalid)?, None)),
        None => {
            let intent: GraphIntent = serde_json::from_slice(body).map_err(invalid)?;
            Ok((intent.artifact_link, Some(intent.graph)))
        }
    }
}

fn destination_access(
    op: &Operation<'_>,
    node: Option<&str>,
    graph: Option<&Graph>,
) -> Result<(), Failure> {
    if let Some(node) = node {
        let current = op.load_node(node)?;
        let tree = forest::tree(&current.path);
        if tree == "history"
            || !op.permitted(tree, &current.path, READ)?
            || !op.permitted(tree, &current.path, WRITE)?
        {
            return Err(op.denied_node_mutation(&current.path)?);
        }
    } else if graph_access(op, graph.ok_or_else(Failure::internal)?, true)? == GraphAccess::Hidden {
        return Err(hidden());
    }
    Ok(())
}

fn coordinate_destination(
    op: &Operation<'_>,
    node: Option<&str>,
    id: &str,
    action: &str,
) -> Result<Reply, Failure> {
    let (intent, graph) = parse_target(&op.req.body, node)?;
    validate_source(&intent.source_project, &intent.artifact)?;
    destination_access(op, node, graph.as_ref())?;
    let key = holds::key(node, id);
    let existing = match node {
        Some(node) => lookup(op, node, id)?,
        None => graph_record(op, id)?,
    };
    if let (Some(graph), Some(existing)) = (&graph, &existing) {
        let original = record_graph(existing)?;
        if *graph != original {
            destination_access(op, None, Some(&original))?;
        }
    }
    let same_source = existing.as_ref().is_some_and(|value| {
        value["source_project"] == intent.source_project && value["artifact"] == intent.artifact
    });
    let link = json!({"source_project":intent.source_project,"artifact":intent.artifact});
    if action == "prepare" {
        if holds::tombstoned(op, &key)?
            || existing
                .as_ref()
                .is_some_and(|value| value["detached"] != 0 || !same_source)
        {
            return Err(Failure::new(409, "artifact link ID already used"));
        }
        holds::prepare(op, &key, &link)?;
        return Ok(Reply {
            status: 200,
            body: json!({}),
        });
    }
    let state = if same_source
        && existing
            .as_ref()
            .is_some_and(|value| value["detached"] == 0)
    {
        "confirmed"
    } else {
        if existing.is_none() && !holds::tombstoned(op, &key)? {
            op.consume_event()?;
            op.query(
                "INSERT INTO artifact_link_tombstones(key) VALUES (?1)",
                &[json!(key)],
            )?;
        }
        "released"
    };
    if same_source || holds::prepared(op, &key, &link)? {
        holds::record(op, &key, &link, state)?;
    }
    Ok(Reply {
        status: 200,
        body: json!({"id":id,"state":state}),
    })
}

fn linked_write(op: &Operation<'_>, node: Option<&str>, id: &str) -> Result<Reply, Failure> {
    let key = holds::key(node, id);
    let deleting = op.req.method == "DELETE";
    if !deleting && holds::tombstoned(op, &key)? {
        return Err(Failure::new(409, "artifact link ID already used"));
    }
    let previous_graph = if deleting && node.is_none() {
        graph_record(op, id)?
    } else {
        None
    };
    let mut reply = match node {
        Some(node) => mutate(op, node, id)?,
        None => graph_link(op, id, false)?,
    };
    let link = previous_graph.as_ref().unwrap_or(&reply.body);
    if !deleting || holds::prepared(op, &key, link)? {
        holds::record(
            op,
            &key,
            link,
            if deleting { "released" } else { "confirmed" },
        )?;
        if deleting {
            let release =
                json!({"source_project":link["source_project"],"artifact":link["artifact"]});
            reply.body["_release"] = release;
        }
    }
    Ok(reply)
}

async fn retention_preview<F, Fut>(
    source: &str,
    route: &str,
    dispatch: &mut F,
) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    use crate::artifact_reference_attestation::{Attestation, Family};
    let id = route.rsplit('/').next().ok_or_else(hidden)?;
    let scan = || {
        Step::new(
            source,
            "GET",
            format!("/_artifact-links/retention-source/{id}"),
        )
    };
    let baseline = dispatch(scan()).await?.body;
    let mut report = baseline["report"].clone();
    let projects = baseline["projects"]
        .as_array()
        .ok_or_else(Failure::internal)?;
    let artifacts: Vec<String> =
        serde_json::from_value(baseline["family"].clone()).map_err(|_| Failure::internal())?;
    let mut unavailable = baseline["limited"] == true || baseline["ambiguous"] == true;
    let mut unfinished = false;
    let mut active_graph = false;
    let mut pending_reference = false;
    let mut non_task_reference = false;
    let policy_days = report["policy"]["finished_days"].as_i64();
    let mut deadline = report["projected_deadline"].as_i64();
    if let (Some(days), Some(current)) = (policy_days, deadline.as_mut()) {
        let family = Family {
            source_project: source.into(),
            artifacts,
        };
        for project in projects {
            let Some(project) = project.as_str() else {
                unavailable = true;
                continue;
            };
            let Ok(step) = family.destination_step(project) else {
                unavailable = true;
                continue;
            };
            let result = dispatch(step).await.and_then(|reply| {
                serde_json::from_value::<Attestation>(reply.body).map_err(|_| Failure::internal())
            });
            match result {
                Ok(attested) => {
                    unfinished |= attested.unfinished_ticket;
                    active_graph |= attested.active_graph;
                    pending_reference |= attested.pending_reference;
                    non_task_reference |= attested.non_task_reference;
                    if let Some(finished) = attested.latest_finished_at {
                        *current = (*current).max(
                            crate::artifact_reference_attestation::public_remote_deadline(
                                finished, days,
                            ),
                        );
                    }
                }
                Err(_) => unavailable = true,
            }
        }
        if dispatch(scan()).await?.body != baseline {
            return Err(Failure::new(409, "artifact reference inventory changed"));
        }
        report["projected_deadline"] = json!(deadline);
    }
    let blockers = report["blockers"]
        .as_array_mut()
        .ok_or_else(Failure::internal)?;
    for (applies, label) in [
        (unfinished, "unfinished_ticket"),
        (active_graph, "source_hold"),
        (pending_reference, "pending_reference"),
        (non_task_reference, "non_task_reference"),
        (unavailable, "unavailable_inventory"),
    ] {
        if applies && !blockers.iter().any(|blocker| *blocker == label) {
            blockers.push(json!(label));
        }
    }
    Ok(Reply {
        status: 200,
        body: report,
    })
}

pub(super) fn retention_hold_key(node: &str, id: &str) -> String {
    holds::key(Some(node), id)
}

pub(super) fn local(op: &Operation<'_>, parts: &[&str]) -> Result<Reply, Failure> {
    if op.req.now > op.req.valid_until {
        return Err(Failure::new(401, "authentication event expired"));
    }
    match (op.req.method.as_str(), parts) {
        ("POST", ["_artifact-links", "recovery-begin", id]) => {
            crate::artifact_retention_audit::begin_recovery(op, id)
        }
        ("POST", ["_artifact-links", "recovery-mark", id]) => {
            crate::artifact_retention_audit::mark_recovery(op, id)
        }
        ("POST", ["_artifact-links", "collect-begin", id]) => {
            crate::artifact_retention_audit::begin_collection(op, id)
        }
        ("POST", ["_artifact-links", "collect-fence"]) => {
            crate::artifact_retention_audit::fence_collection(op, &op.parse()?)
        }
        ("POST", ["_artifact-links", "collect-unfence"]) => {
            crate::artifact_retention_audit::unfence_collection(op, &op.parse()?)
        }
        ("POST", ["_artifact-links", "collect-attest"]) => {
            crate::artifact_retention_audit::attest_collection(op, &op.parse()?)
        }
        ("POST", ["_artifact-links", "collect-commit", id]) => {
            crate::artifact_retention_audit::finish_collection(op, id)
        }
        ("POST", ["_artifact-links", "collect-recovered", id]) => {
            crate::artifact_retention_audit::recovered_collection(op, id)
        }
        ("POST", ["_artifact-links", "collect-abort", id]) => {
            crate::artifact_retention_audit::abort_collection(op, id)
        }
        ("POST", ["_artifact-links", "audit-source", id]) => {
            crate::artifact_retention_audit::source(op, id)
        }
        ("POST", ["_artifact-links", "audit-destination"]) => {
            crate::artifact_retention_audit::destination(op, &op.parse()?)
        }
        ("POST", ["_artifact-links", "audit-commit", id]) => {
            crate::artifact_retention_audit::commit(op, id)
        }
        ("GET", ["_artifact-links", "retention-source", id]) => {
            crate::workspace_retention::destination_scan(op, id)
        }
        ("POST", ["_artifact-links", "attest-destination"]) => {
            crate::artifact_reference_attestation::attest(op, &op.parse()?)
        }
        (
            "GET",
            [
                "_artifact-links",
                "source",
                artifact,
                mode @ ("read" | "link"),
            ],
        ) => crate::workspace_artifacts::link_metadata(op, artifact, *mode == "link"),
        (
            "POST",
            [
                "_artifact-links",
                "node",
                node,
                id,
                action @ ("prepare" | "reconcile"),
            ],
        ) => coordinate_destination(op, Some(node), id, action),
        (
            "POST",
            [
                "_artifact-links",
                "graph",
                id,
                action @ ("prepare" | "reconcile"),
            ],
        ) => coordinate_destination(op, None, id, action),
        ("GET", ["_artifact-links", "node", node, id]) => {
            op.get_node(node)?;
            Ok(Reply {
                status: 200,
                body: lookup(op, node, id)?.ok_or_else(hidden)?,
            })
        }
        (
            "GET",
            [
                "_artifact-links",
                "conversation-catalog",
                mode @ ("read" | "write"),
            ],
        ) => {
            crate::workspace_artifacts::authorize(op, READ)?;
            if *mode == "write" {
                crate::workspace_artifacts::authorize(op, WRITE)?;
            }
            Ok(Reply {
                status: 200,
                body: json!({}),
            })
        }
        ("GET", ["_artifact-links", "source", artifact, "model"]) => {
            let mut reply = crate::workspace_artifacts::link_metadata(op, artifact, false)?;
            reply.body["streamed"] = json!(
                !op.query(
                    "SELECT 1 FROM workspace_uploads WHERE id=?1 AND state='published'",
                    &[json!(artifact)],
                )?
                .is_empty()
            );
            Ok(reply)
        }
        ("GET", ["_artifact-links", "list", target]) => list_destination(op, target),
        ("POST", ["_artifact-links", "hold", action]) => holds::source(op, action),
        ("POST", ["_artifact-links", "conversation-hold", "reserve"]) => {
            holds::source_with_access(op, "reserve", true)
        }
        ("POST" | "PUT", ["_artifact-links", "outbox", key]) => holds::outbox(op, key),
        ("PUT" | "DELETE", ["_artifact-links", "node", node, id]) => {
            linked_write(op, Some(node), id)
        }
        ("PUT" | "DELETE", ["_artifact-links", "graph", id]) => linked_write(op, None, id),
        ("GET", ["_artifact-links", "graph", id]) => graph_link(op, id, false),
        ("GET", ["_artifact-links", "graph", id, "detach"]) => graph_link(op, id, true),
        ("GET", ["_artifact-links", "reverse", project, artifact, after @ ..]) => {
            let cursor = match after {
                [] => None,
                [token] => Some(decode_cursor(token)?),
                _ => return Err(invalid_cursor()),
            };
            reverse_page(op, project, artifact, cursor)
        }
        _ => Err(hidden()),
    }
}

#[derive(Deserialize, Serialize)]
enum ReverseCursor {
    Node { node: String, id: String },
    Graph { id: String },
}

fn invalid_cursor() -> Failure {
    Failure::bad_request("invalid reverse links cursor")
}

fn decode_cursor(token: &str) -> Result<ReverseCursor, Failure> {
    if token.len() > 512 {
        return Err(invalid_cursor());
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| invalid_cursor())?;
    let cursor: ReverseCursor = serde_json::from_slice(&bytes).map_err(|_| invalid_cursor())?;
    match &cursor {
        ReverseCursor::Node { node, id } => {
            validate_id(node)?;
            validate_id(id)?;
        }
        ReverseCursor::Graph { id } => validate_id(id)?,
    }
    Ok(cursor)
}

fn reverse_page(
    op: &Operation<'_>,
    project: &str,
    artifact: &str,
    cursor: Option<ReverseCursor>,
) -> Result<Reply, Failure> {
    let branches = json!(json!(op.read_branches()?).to_string());
    let mut links = match &cursor {
        Some(ReverseCursor::Graph { .. }) => Vec::new(),
        previous => {
            let (node, id) = match previous {
                Some(ReverseCursor::Node { node, id }) => (node.as_str(), id.as_str()),
                _ => ("", ""),
            };
            op.query(
                "SELECT a.node,a.id,a.relation,a.node_version,a.work_revision FROM artifact_links a
                 JOIN nodes n ON n.id=a.node WHERE a.source_project=?1 AND a.artifact=?2
                   AND a.detached=0 AND (a.node,a.id)>(?3,?4)
                   AND EXISTS (SELECT 1 FROM json_each(?5) b WHERE substr(n.path,1,length(b.value))=b.value)
                 ORDER BY a.node,a.id LIMIT ?6",
                &[json!(project),json!(artifact),json!(node),json!(id),branches.clone(),json!(REVERSE_PAGE+1)],
            )?
        }
    };
    let mut graph_after = match cursor {
        Some(ReverseCursor::Graph { id }) => id,
        _ => String::new(),
    };
    let mut visibility = HashMap::new();
    while links.len() <= REVERSE_PAGE {
        let candidates = op.query(
            "SELECT id,destination,graph_source,graph_version,relation FROM graph_artifact_links
             WHERE source_project=?1 AND artifact=?2 AND detached=0 AND id>?3
               AND EXISTS (SELECT 1 FROM json_each(?4) b WHERE substr(destination,1,length(b.value))=b.value)
             ORDER BY id LIMIT ?5",
            &[json!(project),json!(artifact),json!(graph_after),branches.clone(),json!(REVERSE_PAGE)],
        )?;
        if candidates.is_empty() {
            break;
        }
        for row in candidates {
            graph_after = row["id"].as_str().ok_or_else(Failure::internal)?.into();
            let graph = record_graph(&row)?;
            let access = match visibility.get(&graph) {
                Some(access) => *access,
                None => {
                    let access = graph_access(op, &graph, false)?;
                    visibility.insert(graph, access);
                    access
                }
            };
            if access == GraphAccess::Readable {
                links.push(row);
                if links.len() > REVERSE_PAGE {
                    break;
                }
            }
        }
    }
    let after = if links.len() > REVERSE_PAGE {
        links.truncate(REVERSE_PAGE);
        let last = links.last().ok_or_else(Failure::internal)?;
        let id = last["id"]
            .as_str()
            .ok_or_else(Failure::internal)?
            .to_owned();
        let cursor = match last["node"].as_str() {
            Some(node) => ReverseCursor::Node {
                node: node.into(),
                id,
            },
            None => ReverseCursor::Graph { id },
        };
        Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&cursor).map_err(|_| Failure::internal())?))
    } else {
        None
    };
    Ok(Reply {
        status: 200,
        body: json!({"links":links,"after":after}),
    })
}

#[cfg(test)]
mod coordination_tests {
    use super::*;
    use std::{
        future::ready,
        task::{Context, Poll, Waker},
    };

    fn complete<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        let Poll::Ready(result) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("the simulated project dispatcher never suspends");
        };
        result
    }

    #[test]
    fn maximum_graph_descriptor_can_list_visible_links() {
        struct ReadableGraph;
        impl crate::Db for ReadableGraph {
            fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
                if args.len() == 7 {
                    Ok(vec![json!({"id":"reader"})])
                } else if sql.contains("rdf_index_revisions revision") {
                    Ok(vec![json!({"parts":0})])
                } else if sql.contains("FROM graph_artifact_links") {
                    Ok(Vec::new())
                } else {
                    Err(format!("unexpected SQL: {sql}"))
                }
            }
        }
        let graph = Graph {
            destination: format!("/spec/{}/", "p".repeat(1017)),
            graph_source: "\"".repeat(1024),
            graph_version: 1,
        };
        crate::imports::validate_binding(&graph.destination, &graph.graph_source).unwrap();
        let target = ListTarget {
            node: None,
            graph: Some(graph),
        };
        let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&target).unwrap());
        assert!(encoded.len() > 4096 && encoded.len() <= 8192);
        let req = Request {
            method: "GET".into(),
            route: String::new(),
            body: Vec::new(),
            principal: "reader".into(),
            event_id: String::new(),
            valid_until: 100,
            now: 50,
            operator: "operator".into(),
        };
        let op = Operation::new(&ReadableGraph, &req, "project", 0);
        assert_eq!(list_destination(&op, &encoded).unwrap().body, json!([]));
        assert_eq!(
            list_destination(&op, &"A".repeat(8193))
                .err()
                .unwrap()
                .status,
            404
        );
    }

    #[test]
    fn detach_returns_destination_receipt_after_lost_source_response() {
        let artifact = "1".repeat(32);
        let req = Request {
            method: "DELETE".into(),
            route: "/nodes/ticket/artifact-links/link".into(),
            body: vec![],
            principal: "caller".into(),
            event_id: "fixture".into(),
            valid_until: 100,
            now: 50,
            operator: "operator".into(),
        };
        let mut attempts = 0;
        let mut acked = false;
        for turn in 0..2 {
            let reply = complete(coordinate(&req, "destination", |step| {
                let reply = if step.route == "/_artifact-links/node/ticket/link" {
                    assert_eq!(step.method, "DELETE");
                    assert_eq!(step.project, "destination");
                    json!({"id":"link","detached":1,
                           "_release":{"source_project":"source","artifact":artifact}})
                } else if step.route == "/_artifact-links/hold/released" {
                    assert_eq!(step.project, "source");
                    attempts += 1;
                    if turn == 0 {
                        return ready(Err(Failure::new(503, "lost source response")));
                    }
                    Value::Null
                } else if step.route.starts_with("/_artifact-links/outbox/") {
                    assert_eq!(step.project, "destination");
                    if step.method == "PUT" {
                        acked = true;
                        Value::Null
                    } else {
                        json!({"source_project":"source","artifact":artifact,"state":"released"})
                    }
                } else {
                    panic!("detach must not look up source metadata");
                };
                ready(Ok(Reply {
                    status: 200,
                    body: reply,
                }))
            }))
            .unwrap();
            assert_eq!(reply.body, json!({"id":"link","detached":1}));
            assert_eq!(acked, turn == 1);
        }
        assert_eq!(attempts, 2);
    }
}

#[cfg(test)]
mod retention_transport_tests {
    use super::*;

    fn preview_with(limited: bool, change_on_recheck: bool) -> Result<Reply, Failure> {
        let requested = "/artifact-retention/11111111111111111111111111111111";
        let mut scans = 0;
        let mut dispatch = |step: Step| {
            std::future::ready(if step.project == "missing" {
                Err(Failure::new(503, "reference inventory unavailable"))
            } else {
                scans += 1;
                Ok(Reply {
                    status: 200,
                    body: json!({
                        "report":{"policy":{"finished_days":7},"blockers":["unverified_inventory"],
                            "projected_deadline":if change_on_recheck && scans==2 {2} else {1}},
                        "family":["11111111111111111111111111111111"],
                        "projects":if limited {vec![]} else {vec!["missing"]},
                        "limited":limited,
                    }),
                })
            })
        };
        let mut future = std::pin::pin!(retention_preview("archive", requested, &mut dispatch));
        match future
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(result) => result,
            std::task::Poll::Pending => panic!("immediate fixture must finish synchronously"),
        }
    }

    #[test]
    fn limited_or_unavailable_remote_inventory_reports_only_a_coarse_blocker() {
        for limited in [false, true] {
            let reply = preview_with(limited, false).unwrap();
            assert_eq!(
                reply.body["blockers"],
                json!(["unverified_inventory", "unavailable_inventory"])
            );
            assert!(!reply.body.to_string().contains("missing"));
        }
    }

    #[test]
    fn changed_source_snapshot_rejects_remote_results() {
        assert_eq!(preview_with(false, true).unwrap_err().status, 409);
    }
}

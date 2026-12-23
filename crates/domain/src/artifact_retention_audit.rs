//! Signed audit and notice decisions. These observations do not authorize deletion.
use std::{collections::BTreeSet, future::Future};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation, Reply, Request,
    artifact_links::Step,
    artifact_reference_attestation::{Attestation, Family},
    workspace_artifacts, workspace_retention,
};

const DAY: i64 = 86_400;
const GRACE: i64 = 7 * DAY;
const MAX_HOLDS: usize = 128;
const MAX_PROJECTS: usize = 16;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hold {
    artifact: String,
    destination: String,
    key: String,
    state: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkProof {
    artifact: String,
    key: String,
    node_version: i64,
    link_version: i64,
    finished_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectProof {
    revision: Vec<Value>,
    observations: Attestation,
    links: Vec<LinkProof>,
    limited: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    policy_revision: i64,
    revision: Vec<Value>,
    family: Family,
    holds: Vec<Hold>,
    blockers: BTreeSet<String>,
    deadline: Option<i64>,
    finished_days: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Blocked,
    WaitingForDeadline,
    Notice,
    GraceElapsed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    status: Status,
    blockers: BTreeSet<String>,
    projected_deadline: Option<i64>,
    notice_at: Option<i64>,
    grace_at: Option<i64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    snapshot: String,
    fingerprint: String,
    blockers: BTreeSet<String>,
    deadline: Option<i64>,
}

pub enum AuditStep {
    Project(Step),
    Chat { project: String, artifact: String },
}

fn unavailable() -> Failure {
    Failure::new(503, "artifact retention audit unavailable")
}

fn parse<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, Failure> {
    serde_json::from_value(value).map_err(|_| unavailable())
}

fn hash(value: &impl Serialize) -> Result<String, Failure> {
    let raw = serde_json::to_vec(value).map_err(|_| Failure::internal())?;
    Ok(hex::encode(Sha256::digest(raw)))
}

pub fn route<'a>(method: &str, route: &'a str) -> Option<&'a str> {
    if method != "POST" {
        return None;
    }
    route
        .strip_prefix("/artifact-retention/")?
        .strip_suffix("/audit")
        .filter(|id| workspace_artifacts::id_valid(id))
}

fn project(project: &str, path: String, body: Vec<u8>) -> AuditStep {
    AuditStep::Project(Step {
        project: project.into(),
        method: "POST",
        route: path,
        body,
    })
}

pub async fn coordinate<F, Fut>(
    req: &Request,
    source: &str,
    mut dispatch: F,
) -> Result<Reply, Failure>
where
    F: FnMut(AuditStep) -> Fut,
    Fut: Future<Output = Result<Reply, Failure>>,
{
    let id = route(&req.method, &req.route).ok_or_else(unavailable)?;
    let source_step = || {
        project(
            source,
            format!("/_artifact-links/audit-source/{id}"),
            req.body.clone(),
        )
    };
    let baseline: Snapshot = parse(dispatch(source_step()).await?.body)?;
    let mut blockers = baseline.blockers.clone();
    let mut deadline = baseline.deadline;
    let mut witnessed = Vec::new();

    let mut projects: BTreeSet<&str> = baseline
        .holds
        .iter()
        .map(|hold| hold.destination.as_str())
        .collect();
    projects.insert(source);
    if projects.len() > MAX_PROJECTS {
        blockers.insert("unavailable_inventory".into());
    }
    for destination in projects.into_iter().take(MAX_PROJECTS) {
        let step = project(
            destination,
            "/_artifact-links/audit-destination".into(),
            serde_json::to_vec(&baseline.family).map_err(|_| Failure::internal())?,
        );
        let proof: ProjectProof = match dispatch(step).await.and_then(|reply| parse(reply.body)) {
            Ok(proof) => proof,
            Err(_) => {
                blockers.insert("unavailable_inventory".into());
                continue;
            }
        };
        let observation = &proof.observations;
        for (present, label) in [
            (proof.limited, "unavailable_inventory"),
            (observation.unfinished_ticket, "unfinished_ticket"),
            (observation.active_graph, "graph_reference"),
            (observation.pending_reference, "pending_reference"),
            (observation.non_task_reference, "non_task_reference"),
        ] {
            if present {
                blockers.insert(label.into());
            }
        }
        if let (Some(current), Some(finished)) = (deadline.as_mut(), observation.latest_finished_at)
        {
            *current =
                (*current).max(finished.saturating_add(baseline.finished_days.saturating_mul(DAY)));
        }
        for hold in baseline
            .holds
            .iter()
            .filter(|hold| hold.destination == destination)
        {
            if hold.state != "confirmed"
                || !proof
                    .links
                    .iter()
                    .any(|link| link.artifact == hold.artifact && link.key == hold.key)
            {
                blockers.insert("unmatched_source_hold".into());
            }
        }
        witnessed.push(json!({"destination":destination,"proof":proof}));
    }
    for artifact in &baseline.family.artifacts {
        match dispatch(AuditStep::Chat {
            project: source.into(),
            artifact: artifact.clone(),
        })
        .await
        .and_then(|reply| {
            parse::<crate::iam_conversation_attachments::SourceObservation>(reply.body)
        }) {
            Ok(observation) => {
                if observation.protected {
                    blockers.insert("chat_reference".into());
                }
                witnessed.push(json!({"artifact":artifact,"chat":observation}));
            }
            Err(_) => {
                blockers.insert("unavailable_inventory".into());
            }
        }
    }
    let snapshot = hash(&baseline)?;
    let commit = Commit {
        fingerprint: hash(
            &json!({"snapshot":snapshot,"observations":witnessed,"deadline":deadline}),
        )?,
        snapshot,
        blockers,
        deadline,
    };
    dispatch(project(
        source,
        format!("/_artifact-links/audit-commit/{id}"),
        serde_json::to_vec(&commit).map_err(|_| Failure::internal())?,
    ))
    .await
}

fn epoch(op: &Operation<'_>) -> Result<i64, Failure> {
    op.query(
        "SELECT revision FROM artifact_retention_audit_epoch WHERE singleton=1",
        &[],
    )?
    .pop()
    .and_then(|row| row["revision"].as_i64())
    .ok_or_else(unavailable)
}

fn family_epoch(
    op: &Operation<'_>,
    family: &Family,
    include_local: bool,
) -> Result<Vec<Value>, Failure> {
    op.query(
        "SELECT source_project,artifact,revision FROM artifact_retention_reference_epochs
            WHERE (source_project=?1 OR (?2=1 AND source_project=''))
              AND artifact IN (SELECT value FROM json_each(?3))
            ORDER BY source_project,artifact",
        &[
            json!(family.source_project),
            json!(i64::from(include_local)),
            json!(json!(family.artifacts).to_string()),
        ],
    )
}

fn snapshot(op: &Operation<'_>, id: &str) -> Result<Snapshot, Failure> {
    op.require_project_administrator()?;
    let scan = workspace_retention::destination_scan(op, id)?.body;
    let artifacts: Vec<String> = parse(scan["family"].clone())?;
    let mut blockers: BTreeSet<String> = parse::<Vec<String>>(scan["report"]["blockers"].clone())?
        .into_iter()
        .filter(|reason| !matches!(reason.as_str(), "source_hold" | "unverified_inventory"))
        .collect();
    if scan["limited"] == true || artifacts.is_empty() {
        blockers.insert("unavailable_inventory".into());
    }
    let family = Family {
        source_project: op.project.into(),
        artifacts,
    };
    let args = [json!(json!(family.artifacts).to_string())];
    let mut holds = op.query(
        "SELECT artifact,destination,key,state FROM artifact_source_holds
         WHERE artifact IN (SELECT value FROM json_each(?1)) AND state!='released'
         ORDER BY destination,artifact,key LIMIT 129",
        &args,
    )?;
    if holds.len() > MAX_HOLDS {
        blockers.insert("unavailable_inventory".into());
        holds.truncate(MAX_HOLDS);
    }
    if !op
        .query(
            "SELECT 1 FROM build_evidence WHERE id IN (SELECT value FROM json_each(?1)) LIMIT 1",
            &args,
        )?
        .is_empty()
    {
        blockers.insert("build_evidence".into());
    }
    Ok(Snapshot {
        policy_revision: epoch(op)?,
        revision: family_epoch(op, &family, true)?,
        family,
        holds: parse(json!(holds))?,
        blockers,
        deadline: scan["report"]["projected_deadline"].as_i64(),
        finished_days: scan["report"]["policy"]["finished_days"]
            .as_i64()
            .unwrap_or(0),
    })
}

pub(super) fn source(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    op.parse::<Empty>()?;
    Ok(Reply {
        status: 200,
        body: json!(snapshot(op, id)?),
    })
}

pub(super) fn destination(op: &Operation<'_>, family: &Family) -> Result<Reply, Failure> {
    let observations = parse(crate::artifact_reference_attestation::attest(op, family)?.body)?;
    let args = [
        json!(family.source_project),
        json!(json!(family.artifacts).to_string()),
    ];
    let rows = op.query(
        "SELECT l.node,l.id,l.artifact,n.version AS node_version,l.node_version AS link_version,t.finished_at
            FROM artifact_links l JOIN nodes n ON n.id=l.node
            JOIN artifact_reference_ticket_completion t ON t.id=l.node
            WHERE l.source_project=?1 AND l.artifact IN (SELECT value FROM json_each(?2))
                AND l.detached=0 AND t.finished_at>0
            ORDER BY l.node,l.id LIMIT 129",
        &args,
    )?;
    let limited = rows.len() > MAX_HOLDS;
    let mut links = Vec::new();
    for row in rows.into_iter().take(MAX_HOLDS) {
        let field = |name: &str| row[name].as_str().ok_or_else(unavailable);
        links.push(LinkProof {
            artifact: field("artifact")?.into(),
            key: crate::artifact_links::retention_hold_key(field("node")?, field("id")?),
            node_version: row["node_version"]
                .as_i64()
                .filter(|value| *value > 0)
                .ok_or_else(unavailable)?,
            link_version: row["link_version"]
                .as_i64()
                .filter(|value| *value > 0)
                .ok_or_else(unavailable)?,
            finished_at: row["finished_at"]
                .as_i64()
                .filter(|value| *value <= op.req.now)
                .ok_or_else(unavailable)?,
        });
    }
    Ok(Reply {
        status: 200,
        body: json!(ProjectProof {
            revision: family_epoch(op, family, false)?,
            observations,
            links,
            limited
        }),
    })
}

pub(super) fn commit(op: &Operation<'_>, id: &str) -> Result<Reply, Failure> {
    let audit: Commit = op.parse()?;
    let snapshot = snapshot(op, id)?;
    if hash(&snapshot)? != audit.snapshot
        || !snapshot.blockers.is_subset(&audit.blockers)
        || audit.deadline.is_some() != snapshot.deadline.is_some()
        || audit.deadline < snapshot.deadline
    {
        return Err(Failure::new(409, "artifact reference inventory changed"));
    }
    op.consume_event()?;
    let now = op.req.now;
    let mut result = Decision {
        status: Status::Blocked,
        blockers: audit.blockers,
        projected_deadline: audit.deadline.map(|deadline| {
            crate::artifact_reference_attestation::public_remote_deadline(deadline, 0)
        }),
        notice_at: None,
        grace_at: None,
    };
    if !result.blockers.is_empty() || audit.deadline.is_none_or(|deadline| deadline > now) {
        op.query(
            "DELETE FROM artifact_retention_notices WHERE artifact=?1",
            &[json!(id)],
        )?;
        if result.blockers.is_empty() {
            result.status = Status::WaitingForDeadline;
        }
    } else {
        let row=op.query(
            "INSERT INTO artifact_retention_notices VALUES (?1,?2,?3)
             ON CONFLICT(artifact) DO UPDATE SET fingerprint=excluded.fingerprint,
               noticed_at=CASE WHEN fingerprint=excluded.fingerprint THEN noticed_at ELSE excluded.noticed_at END
             RETURNING noticed_at",
            &[json!(id),json!(audit.fingerprint),json!(now)]
        )?.pop().ok_or_else(Failure::internal)?;
        let notice = row["noticed_at"].as_i64().ok_or_else(Failure::internal)?;
        let grace = notice.saturating_add(GRACE);
        result.notice_at = Some(notice);
        result.grace_at = Some(grace);
        result.status = if grace <= now {
            Status::GraceElapsed
        } else {
            Status::Notice
        };
    }
    let body = json!(result);
    op.query(
        "INSERT INTO artifact_retention_audits VALUES (?1,?2,?3,?4,?5)",
        &[
            json!(op.req.event_id),
            json!(id),
            json!(now),
            json!(op.req.principal),
            json!(body.to_string()),
        ],
    )?;
    Ok(Reply { status: 200, body })
}

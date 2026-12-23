use super::*;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    pub artifact: String,
    pub destination: String,
    pub key: String,
}

impl Identity {
    fn validate(&self) -> Result<(), Failure> {
        validate_source(&self.destination, &self.artifact)?;
        if self.key.len() != 64 || !self.key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Failure::bad_request("invalid artifact link hold"));
        }
        Ok(())
    }

    pub(super) fn step(&self, project: &str, action: &str) -> Result<Step, Failure> {
        let mut step = Step::new(project, "POST", format!("{PREFIX}/hold/{action}"));
        step.body = serde_json::to_vec(self).map_err(|_| Failure::internal())?;
        Ok(step)
    }
}

pub(super) fn key(node: Option<&str>, id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"tixology/artifact-link/hold/v1\0");
    digest.update(node.unwrap_or_default());
    digest.update([0]);
    digest.update(id);
    hex::encode(digest.finalize())
}

pub(super) fn source(op: &Operation<'_>, action: &str) -> Result<Reply, Failure> {
    let hold: Identity = op.parse()?;
    hold.validate()?;
    let args = &[
        json!(hold.artifact),
        json!(hold.destination),
        json!(hold.key),
    ];
    match action {
        "reserve" => {
            crate::workspace_artifacts::link_metadata(op, &hold.artifact, true)?;
            op.query(
                "INSERT INTO artifact_source_holds(artifact,destination,key)
                      VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
                args,
            )?;
            if op
                .query(
                    "SELECT 1 FROM artifact_source_holds WHERE artifact=?1 AND destination=?2
                         AND key=?3 AND state!='released'",
                    args,
                )?
                .is_empty()
            {
                return Err(Failure::new(409, "artifact link ID already used"));
            }
        }
        "confirmed" => {
            op.query(
                "UPDATE artifact_source_holds SET state='confirmed' WHERE artifact=?1
                      AND destination=?2 AND key=?3 AND state='reserved'",
                args,
            )?;
        }
        "released" => {
            op.query(
                "UPDATE artifact_source_holds SET state='released'
                      WHERE artifact=?1 AND destination=?2 AND key=?3 AND state!='released'",
                args,
            )?;
        }
        _ => return Err(hidden()),
    }
    Ok(Reply {
        status: 200,
        body: json!({}),
    })
}

pub(super) fn tombstoned(op: &Operation<'_>, key: &str) -> Result<bool, Failure> {
    Ok(!op
        .query(
            "SELECT 1 FROM artifact_link_tombstones WHERE key=?1",
            &[json!(key)],
        )?
        .is_empty())
}

pub(super) fn record(
    op: &Operation<'_>,
    key: &str,
    link: &Value,
    state: &str,
) -> Result<(), Failure> {
    op.query(
        "INSERT INTO artifact_link_outbox(key,source_project,artifact,state)
         VALUES (?1,?2,?3,?4)
         ON CONFLICT(key,source_project,artifact) DO UPDATE SET state='released',delivered=0
         WHERE excluded.state='released'",
        &[
            json!(key),
            link["source_project"].clone(),
            link["artifact"].clone(),
            json!(state),
        ],
    )?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Message {
    pub source_project: String,
    pub artifact: String,
    pub state: String,
}

pub(super) fn outbox(op: &Operation<'_>, key: &str) -> Result<Reply, Failure> {
    let body = if op.req.method == "GET" {
        json!(op.query(
            "SELECT source_project,artifact,state FROM artifact_link_outbox
                  WHERE key=?1 AND delivered=0 ORDER BY source_project,artifact LIMIT 16",
            &[json!(key)]
        )?)
    } else {
        let item: Message = op.parse()?;
        op.query(
            "UPDATE artifact_link_outbox SET delivered=1
                  WHERE key=?1 AND source_project=?2 AND artifact=?3 AND state=?4",
            &[
                json!(key),
                json!(item.source_project),
                json!(item.artifact),
                json!(item.state),
            ],
        )?;
        Value::Null
    };
    Ok(Reply { status: 200, body })
}

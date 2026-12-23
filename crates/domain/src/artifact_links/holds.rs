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
    source_with_access(op, action, true)
}

pub(super) fn source_with_access(
    op: &Operation<'_>,
    action: &str,
    linking: bool,
) -> Result<Reply, Failure> {
    let hold: Identity = op.parse()?;
    hold.validate()?;
    let args = &[
        json!(hold.artifact),
        json!(hold.destination),
        json!(hold.key),
    ];
    match action {
        "reserve" => {
            let metadata = crate::workspace_artifacts::link_metadata(op, &hold.artifact, linking)?;
            reserve(op, args)?;
            return Ok(metadata);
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
                "INSERT INTO artifact_source_holds(artifact,destination,key,state)
                      VALUES (?1,?2,?3,'released')
                      ON CONFLICT(artifact,destination,key) DO UPDATE SET state='released'",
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

fn reserve(op: &Operation<'_>, args: &[Value]) -> Result<(), Failure> {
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
    Ok(())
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
    let item: Message = op.parse()?;
    let args = &[json!(key), json!(item.source_project), json!(item.artifact)];
    let body = if op.req.method == "POST" {
        op.query(
            "SELECT source_project,artifact,state FROM artifact_link_outbox
                  WHERE key=?1 AND source_project=?2 AND artifact=?3 AND delivered=0",
            args,
        )?
        .pop()
        .unwrap_or(Value::Null)
    } else {
        op.query(
            "UPDATE artifact_link_outbox SET delivered=1
                  WHERE key=?1 AND source_project=?2 AND artifact=?3 AND state=?4",
            &[
                args[0].clone(),
                args[1].clone(),
                args[2].clone(),
                json!(item.state),
            ],
        )?;
        Value::Null
    };
    Ok(Reply { status: 200, body })
}

pub(super) fn prepared(op: &Operation<'_>, key: &str, link: &Value) -> Result<bool, Failure> {
    Ok(!op.query(
        "SELECT 1 FROM artifact_link_preparations WHERE key=?1 AND source_project=?2 AND artifact=?3",
        &[json!(key),link["source_project"].clone(),link["artifact"].clone()],
    )?.is_empty())
}

pub(super) fn prepare(op: &Operation<'_>, key: &str, link: &Value) -> Result<(), Failure> {
    op.query(
        "INSERT INTO artifact_link_preparations(key,source_project,artifact)
         VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
        &[
            json!(key),
            link["source_project"].clone(),
            link["artifact"].clone(),
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::rdf_validation_tests::Sqlite;
    use rusqlite::Connection;

    #[test]
    fn stale_confirmation_ack_cannot_clear_a_release() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "CREATE TABLE workspace_uploads(id TEXT,state TEXT);
             CREATE TABLE build_evidence(id TEXT,kind TEXT);",
            include_str!("../../../../migrations/0156_artifact_source_holds.sql")
        ))
        .unwrap();
        let key = "2".repeat(64);
        let first =
            json!({"source_project":"unreachable", "artifact":"1".repeat(32), "state":"confirmed"});
        let second =
            json!({"source_project":"reachable", "artifact":"3".repeat(32), "state":"confirmed"});
        let mut req = Request {
            method: "PUT".into(),
            route: "/_artifact-links/outbox/fixture".into(),
            body: serde_json::to_vec(&second).unwrap(),
            principal: "authorized".into(),
            event_id: "fixture".into(),
            valid_until: 100,
            now: 50,
            operator: "operator".into(),
        };
        let op = Operation::new(&db, &req, "destination", 50_000_000);
        record(&op, &key, &first, "released").unwrap();
        record(&op, &key, &second, "confirmed").unwrap();
        record(&op, &key, &second, "released").unwrap();
        outbox(&op, &key).unwrap(); // Lost confirmation has an old state.
        req.method = "POST".into();
        let op = Operation::new(&db, &req, "destination", 50_000_000);
        let pending = outbox(&op, &key).unwrap().body;
        assert_eq!(pending["state"], "released");
        assert_eq!(pending["source_project"], "reachable");
        req.method = "PUT".into();
        req.body = serde_json::to_vec(&pending).unwrap();
        let op = Operation::new(&db, &req, "destination", 50_000_000);
        outbox(&op, &key).unwrap();
        assert_eq!(
            op.query(
                "SELECT source_project FROM artifact_link_outbox WHERE delivered=0",
                &[]
            )
            .unwrap(),
            vec![json!({"source_project":"unreachable"})]
        );
    }

    #[test]
    fn released_preparation_fences_late_source_admission() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "CREATE TABLE workspace_uploads(id TEXT,state TEXT);
             CREATE TABLE build_evidence(id TEXT,kind TEXT);",
            include_str!("../../../../migrations/0156_artifact_source_holds.sql")
        ))
        .unwrap();
        let hold = Identity {
            artifact: "1".repeat(32),
            destination: "destination".into(),
            key: "2".repeat(64),
        };
        let req = Request {
            method: "POST".into(),
            route: "/_artifact-links/hold/released".into(),
            body: serde_json::to_vec(&hold).unwrap(),
            principal: "authorized".into(),
            event_id: "fixture".into(),
            valid_until: 100,
            now: 50,
            operator: "operator".into(),
        };
        let op = Operation::new(&db, &req, "source", 50_000_000);
        let args = &[
            json!(hold.artifact),
            json!(hold.destination),
            json!(hold.key),
        ];
        source(&op, "released").unwrap();
        source(&op, "released").unwrap();
        assert_eq!(reserve(&op, args).unwrap_err().status, 409);
        // Confirmation replay cannot resurrect released custody.
        source(&op, "confirmed").unwrap();
        assert_eq!(
            op.query("SELECT state FROM artifact_source_holds", &[])
                .unwrap()[0]["state"],
            "released"
        );
    }
}

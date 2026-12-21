//! Idempotent capture using the caller's signed, project-bound transport.
//! Persist a unique operation ID with the title before the first request.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Transport failure or unknown write outcome. Repeat with the original operation ID.
    Offline,
    /// Existing data does not match the capture. Never replace it on retry.
    Conflict,
    Invalid,
    Http(u16),
    Incomplete,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Receipt {
    pub outcome_id: String,
    pub scope_id: String,
}

type Response = Result<(u16, Value), Error>;

pub struct Capture {
    outcome: String,
    scope: String,
    title: String,
}

impl Capture {
    pub fn new(operation_id: &str, title: &str) -> Result<Self, Error> {
        if operation_id.trim().is_empty()
            || operation_id.len() > 128
            || operation_id.chars().any(char::is_control)
            || title.trim().is_empty()
            || title.len() > 512
            || title.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        let digest = Sha256::digest(format!("tix-human-capture-v1:{operation_id}"));
        Ok(Self {
            outcome: format!("idea-{digest:x}"),
            scope: format!("scope-{digest:x}"),
            title: title.into(),
        })
    }
    pub fn outcome_id(&self) -> &str {
        &self.outcome
    }
    pub fn scope_id(&self) -> &str {
        &self.scope
    }

    /// Supply authenticated requests against a single origin, project and identity.
    /// The transport returns the actual HTTP status and decoded body, including errors.
    pub fn apply(
        &self,
        mut send: impl FnMut(&str, &str, Option<Value>) -> Response,
    ) -> Result<Receipt, Error> {
        let parent = json!({
            "id":self.outcome,"title":self.title,"path":format!("/task/{}/",self.outcome),
            "document":{
                "ticket_schema_version":1,
                "planning_maturity":{"version":1,"kind":"outcome","maturity":"unscoped"},
                "capture":{"version":1,"role":"outcome","scope_id":self.scope}
            }
        });
        let child = json!({
            "id":self.scope,"title":"Scope this outcome","path":format!("/task/{}/scope/",self.outcome),
            "document":{
                "ticket_schema_version":1,
                "planning_maturity":{"version":1,"kind":"action","maturity":"executable"},
                "capture":{"version":1,"role":"scope","outcome_id":self.outcome}
            }
        });
        ensure_node(&parent, &mut send)?;
        ensure_node(&child, &mut send)?;
        if !self.has_edge(&mut send)? {
            let edge = json!({"from_id":self.outcome,"kind":"depends_on","to_id":self.scope});
            let (status, _) = send("POST", "/edges", Some(edge))?;
            if !matches!(status, 201 | 409) {
                return Err(Error::Http(status));
            }
            if !self.has_edge(&mut send)? {
                return Err(Error::Conflict);
            }
        }
        Ok(Receipt {
            outcome_id: self.outcome.clone(),
            scope_id: self.scope.clone(),
        })
    }

    fn has_edge(
        &self,
        send: &mut impl FnMut(&str, &str, Option<Value>) -> Response,
    ) -> Result<bool, Error> {
        let mut cursor = Value::Null;
        // The bounded dependency view has at most 512 rows.
        for _ in 0..6 {
            let query = json!({"task":self.outcome,"direction":"upstream","depth":1,"limit":100,
                "include_completed":true,"cursor":cursor});
            let (status, report) = send("POST", "/graph/dependencies", Some(query))?;
            if status != 200 {
                return Err(Error::Http(status));
            }
            if report["version"] != 1
                || report["target"]["kind"] != "task"
                || report["target"]["id"] != self.outcome
                || report["direction"] != "upstream"
                || report["depth"] != 1
                || report["include_completed"] != true
            {
                return Err(Error::Incomplete);
            }
            let rows = report["rows"].as_array().ok_or(Error::Incomplete)?;
            if rows.iter().any(|r| {
                r["kind"] == "depends_on"
                    && r["depth"] == 1
                    && r["consumer"]["kind"] == "task"
                    && r["consumer"]["id"] == self.outcome
                    && r["producer"]["kind"] == "task"
                    && r["producer"]["id"] == self.scope
            }) {
                return Ok(true);
            }
            match report.get("next_cursor") {
                Some(Value::Null) if report["truncated"] == false => return Ok(false),
                Some(Value::String(next))
                    if !next.is_empty() && next.len() <= 128 && rows.len() == 100 =>
                {
                    cursor = json!(next)
                }
                _ => return Err(Error::Incomplete),
            }
        }
        Err(Error::Incomplete)
    }
}

fn ensure_node(
    expected: &Value,
    send: &mut impl FnMut(&str, &str, Option<Value>) -> Response,
) -> Result<(), Error> {
    let route = format!("/nodes/{}", expected["id"].as_str().ok_or(Error::Invalid)?);
    let mut response = send("GET", &route, None)?;
    if response.0 == 404 {
        let (status, _) = send("POST", "/nodes", Some(expected.clone()))?;
        if !matches!(status, 201 | 409) {
            return Err(Error::Http(status));
        }
        // Read back even a successful create. Write-only authority is insufficient.
        response = send("GET", &route, None)?;
    }
    let (status, node) = response;
    if status != 200 {
        return Err(Error::Http(status));
    }
    if ["id", "title", "path"]
        .iter()
        .any(|k| node[*k] != expected[*k])
        || ["ticket_schema_version", "planning_maturity", "capture"]
            .iter()
            .any(|k| node["document"][*k] != expected["document"][*k])
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

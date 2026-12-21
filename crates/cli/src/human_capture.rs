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
    /// The operation ID is project-global. Use a unique, unpredictable ID for every idea.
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
        let initial_parent = ensure_node(&parent, true, &mut send)?;
        let initial_child = ensure_node(&child, initial_parent, &mut send)?;
        if !self.has_edge(&mut send)? {
            if !initial_parent || !initial_child {
                return Err(Error::Conflict);
            }
            let edge = json!({"from_id":self.outcome,"kind":"depends_on","to_id":self.scope});
            let (status, _) = send("POST", "/edges", Some(edge))?;
            check_write(status)?;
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

fn check_write(status: u16) -> Result<(), Error> {
    match status {
        201 | 409 => Ok(()), // Always require signed readback.
        408 | 500..=599 => Err(Error::Offline),
        _ => Err(Error::Http(status)),
    }
}

// A valid, advanced plan may confirm a completed operation but must never
// authorize a late repair that changes the current dependency graph.
fn ensure_node(
    expected: &Value,
    allow_create: bool,
    send: &mut impl FnMut(&str, &str, Option<Value>) -> Response,
) -> Result<bool, Error> {
    let route = format!("/nodes/{}", expected["id"].as_str().ok_or(Error::Invalid)?);
    let mut response = send("GET", &route, None)?;
    if response.0 == 404 {
        if !allow_create {
            return Err(Error::Conflict);
        }
        let (status, _) = send("POST", "/nodes", Some(expected.clone()))?;
        check_write(status)?;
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
        || node["document"]["ticket_schema_version"] != 1
        || ["version", "role", "scope_id", "outcome_id"]
            .iter()
            .any(|k| node["document"]["capture"].get(*k) != expected["document"]["capture"].get(*k))
    {
        return Err(Error::Conflict);
    }
    let plan = &node["document"]["planning_maturity"];
    if plan.as_object().is_none_or(|p| p.len() != 3)
        || plan["version"] != 1
        || !matches!(plan["kind"].as_str(), Some("outcome" | "action"))
        || !match plan["maturity"].as_str() {
            Some("captured" | "unscoped" | "scoping" | "scoped") => true,
            Some("executable") => plan["kind"] == "action",
            _ => false,
        }
    {
        return Err(Error::Conflict);
    }
    Ok(plan == &expected["document"]["planning_maturity"])
}

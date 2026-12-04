use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Db, Failure, Operation,
    authority::{READ, has_review_overlap, permitted_for},
    forest::{not_found, tree},
    validate_id,
};

#[derive(Debug, Deserialize, Serialize)]
pub struct WatchFilter {
    scope: Scope,
    status: Option<Status>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    Task(String),
    Branch(String),
    Approvals,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Open,
    Claimed,
    Completed,
}

impl Status {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Claimed => "claimed",
            Self::Completed => "completed",
        }
    }
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WatchEvent {
    pub id: String,
    pub path: String,
    pub status: String,
}

impl WatchFilter {
    /// Parse the exact signed request route. Watch query values are canonical
    /// IDs and paths, so they need no URL decoding.
    pub fn parse(route: &str) -> Result<Self, Failure> {
        if route == "/watch?queue=approvals" {
            return Ok(Self {
                scope: Scope::Approvals,
                status: None,
            });
        }
        let bad_filter = || {
            Failure::bad_request(
                "watch requires a task ID or task branch and accepts an optional status",
            )
        };
        let query = route.strip_prefix("/watch?").ok_or_else(bad_filter)?;
        let mut scope = None;
        let mut status = None;
        for parameter in query.split('&') {
            let (name, value) = parameter.split_once('=').ok_or_else(bad_filter)?;
            match name {
                "task" if scope.is_none() => {
                    validate_id(value)?;
                    scope = Some(Scope::Task(value.into()));
                }
                "branch" if scope.is_none() => {
                    tixology::validate_path(value)
                        .map_err(|error| Failure::bad_request(error.to_string()))?;
                    if tree(value) != "task" {
                        return Err(bad_filter());
                    }
                    scope = Some(Scope::Branch(value.into()));
                }
                "status" if status.is_none() => {
                    status = Some(match value {
                        "open" => Status::Open,
                        "claimed" => Status::Claimed,
                        "completed" => Status::Completed,
                        _ => return Err(Failure::bad_request("invalid watch status")),
                    });
                }
                _ => return Err(bad_filter()),
            }
        }
        Ok(Self {
            scope: scope.ok_or_else(bad_filter)?,
            status,
        })
    }

    pub fn matches(&self, event: &WatchEvent) -> bool {
        self.status
            .as_ref()
            .is_none_or(|status| status.as_str() == event.status)
            && match &self.scope {
                Scope::Task(id) => *id == event.id,
                Scope::Branch(path) => event.path.starts_with(path),
                Scope::Approvals => event.path == "/approvals/",
            }
    }
}

/// Authorize the subscription against live grant ancestry and revoked keys.
/// A branch subscription requires read access covering its entire range.
pub fn authorize_watch(
    db: &dyn Db,
    principal: &str,
    filter: &WatchFilter,
    now: i64,
) -> Result<(), Failure> {
    let path = match &filter.scope {
        Scope::Task(id) => db
            .query(
                "SELECT path FROM nodes WHERE id = ?1 AND substr(path, 1, 6) = '/task/'",
                &[json!(id)],
            )
            .map_err(|_| Failure::internal())?
            .pop()
            .ok_or_else(Failure::forbidden)?["path"]
            .as_str()
            .ok_or_else(Failure::internal)?
            .to_owned(),
        Scope::Branch(path) => path.clone(),
        Scope::Approvals => {
            return if has_review_overlap(db, now, principal)? {
                Ok(())
            } else {
                Err(Failure::forbidden())
            };
        }
    };
    if !permitted_for(db, now, principal, "task", &path, READ)? {
        return Err(Failure::forbidden());
    }
    Ok(())
}

/// Drain transaction-local status changes. Hosts must commit successfully
/// before publishing these events.
pub fn drain_watch_events(db: &dyn Db) -> Result<Vec<WatchEvent>, Failure> {
    let mut rows = db
        .query(
            "SELECT s.id, s.path, s.status
         FROM task_watch_dirty d CROSS JOIN task_watch_state s ON s.id = d.task_id
         WHERE s.status IS NOT d.previous_status
            OR (s.status = 'claimed' AND d.reclaimed = 1)
         ORDER BY s.id",
            &[],
        )
        .map_err(|_| Failure::internal())?;
    db.query("DELETE FROM task_watch_dirty", &[])
        .map_err(|_| Failure::internal())?;
    rows.extend(
        db.query(
            "DELETE FROM proposal_watch_dirty WHERE true
         RETURNING proposal_id AS id, '/approvals/' AS path, 'approvals' AS status",
            &[],
        )
        .map_err(|_| Failure::internal())?,
    );
    rows.into_iter()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .collect()
}

/// Check current authorization before delivering a proposal wake.
pub fn authorize_approval_event(
    db: &dyn Db,
    principal: &str,
    event: &WatchEvent,
    now: i64,
) -> Result<bool, Failure> {
    crate::proposals::can_receive_proposal(db, now, principal, &event.id)
}

impl Operation<'_> {
    pub(super) fn get_task_status(&self, id: &str) -> Result<Value, Failure> {
        validate_id(id)?;
        let row = self
            .query(
                "SELECT id, path,
                    CASE WHEN status = 'claimed' AND expires_at <= ?2 THEN 'open'
                         ELSE status END AS status
             FROM task_watch_state WHERE id = ?1",
                &[json!(id), json!(self.req.now)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let path = row["path"].as_str().ok_or_else(Failure::internal)?;
        if !self.permitted("task", path, READ)? {
            return Err(not_found());
        }
        Ok(row)
    }
}

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::validate_principal,
    search::{hex_path, prefix_terms, validate_limit},
    ticket_fields::TicketKind,
    validate_id,
};

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Completion {
    #[default]
    Unfinished,
    Completed,
    All,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Open,
    Blocked,
    Claimed,
    Deferred,
    AwaitingReview,
    Reviewing,
    Held,
    Accepted,
    Completed,
    Resolved,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReviewState {
    None,
    AwaitingReview,
    Reviewing,
    Held,
    Accepted,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Filters {
    #[serde(rename = "type")]
    kind: Option<TicketKind>,
    status: Option<Status>,
    phase: Option<String>,
    priority: Option<u8>,
    owner: Option<String>,
    file: Option<String>,
    discovery: Option<String>,
    blocker: Option<String>,
    review: Option<ReviewState>,
    older_than_seconds: Option<u32>,
    newer_than_seconds: Option<u32>,
    text: Option<String>,
    path: Option<String>,
    completion: Option<Completion>,
    #[serde(skip_serializing)]
    cursor: Option<String>,
    #[serde(skip_serializing)]
    limit: Option<u16>,
}

const LIST: &str = include_str!("ticket_list.sql");

impl Operation<'_> {
    pub(super) fn list_tickets(&self) -> Result<Value, Failure> {
        let mut filters: Filters = self.parse()?;
        let limit = filters.limit.unwrap_or(20);
        validate_limit(limit)?;
        if let Some(owner) = &mut filters.owner {
            if owner == "me" {
                *owner = self.req.principal.clone();
            }
            validate_principal(owner)?;
        }
        for id in [&filters.phase, &filters.blocker].into_iter().flatten() {
            validate_id(id)?;
        }
        for field in [&filters.file, &filters.discovery].into_iter().flatten() {
            if field.is_empty() || field.len() > 1024 || field.contains('\0') {
                return Err(Failure::bad_request("invalid file or discovery filter"));
            }
        }
        if let Some(path) = &filters.path {
            tixology::validate_path(path)
                .map_err(|error| Failure::bad_request(error.to_string()))?;
            if !path.starts_with("/task/") {
                return Err(Failure::bad_request("list path must be in the task tree"));
            }
        }

        // Collapse overlapping grant ranges to avoid duplicate rows. Keep the
        // full readable scope for filters that refer to other records.
        let mut branches = self.read_branches()?;
        branches.retain(|branch| branch.starts_with("/task/"));
        branches.sort_unstable();
        let mut scope: Vec<&str> = Vec::new();
        for branch in &branches {
            if scope
                .last()
                .is_none_or(|ancestor| !branch.starts_with(ancestor))
            {
                scope.push(branch);
            }
        }
        let paths: Vec<&str> = scope
            .iter()
            .filter_map(|branch| match filters.path.as_deref() {
                Some(path) if path.starts_with(branch) => Some(path),
                Some(path) if branch.starts_with(path) => Some(*branch),
                None => Some(*branch),
                _ => None,
            })
            .collect();
        let ranges: Vec<_> = paths
            .iter()
            .map(|path| {
                let prefix = path.strip_suffix('/').ok_or_else(Failure::internal)?;
                Ok(json!([path, format!("{prefix}0")]))
            })
            .collect::<Result<_, Failure>>()?;

        let terms = filters.text.as_deref().map(prefix_terms).transpose()?;
        let text = terms.filter(|_| !paths.is_empty()).map(|terms| {
            let scope = paths
                .iter()
                .map(|path| hex_path(path))
                .collect::<Vec<_>>()
                .join(" OR ");
            format!("{{title body aliases}} : ({terms}) AND scope : ({scope})")
        });
        let default_completion = match filters.status {
            Some(Status::Completed) => Completion::Completed,
            Some(Status::Resolved) => Completion::All,
            _ => Completion::Unfinished,
        };
        let completion = filters.completion.unwrap_or(default_completion);
        filters.completion = Some(completion);
        let filters_json = json!(filters).to_string();
        let cursor_binding = json!([
            "ticket-list-v1",
            self.project,
            self.req.principal,
            filters_json,
            scope
        ])
        .to_string();
        let start = filters
            .cursor
            .as_deref()
            .map(|cursor| {
                let (digest, path) = cursor
                    .split_once(':')
                    .ok_or_else(|| Failure::bad_request("invalid list cursor"))?;
                if tixology::validate_path(path).is_err()
                    || !paths.iter().any(|branch| path.starts_with(branch))
                    || digest != cursor_digest(&cursor_binding, path)
                {
                    return Err(Failure::bad_request(
                        "list cursor does not match the filters or scope",
                    ));
                }
                Ok(path)
            })
            .transpose()?;

        // The unfinished variant can seek the partial path index. The all
        // and completed variants can use the ordinary unique path index.
        let (completion, path_index) = match completion {
            Completion::Unfinished => ("n.task_open = 1", "INDEXED BY unfinished_ticket_paths"),
            Completion::Completed => (
                "n.task_open = 0 AND EXISTS (SELECT 1 FROM task_state done
                                            WHERE done.task_id = n.id AND done.completed_at IS NOT NULL)",
                "",
            ),
            Completion::All => ("1", ""),
        };
        let sql = LIST
            .replace("/* completion */", completion)
            .replace("/* path index */", path_index);
        let mut rows = self.query(
            &sql,
            &[
                json!(json!(ranges).to_string()),
                json!(filters_json),
                json!(self.req.now),
                json!(self.now_micros),
                json!(text),
                json!(start),
                json!(u32::from(limit) + 1),
                json!(json!(scope).to_string()),
            ],
        )?;
        let total = rows
            .first()
            .and_then(|row| row["total"].as_u64())
            .ok_or_else(Failure::internal)?;
        rows.retain(|row| !row["id"].is_null());
        let next_cursor = if rows.len() > usize::from(limit) {
            rows.pop();
            let path = rows
                .last()
                .and_then(|row| row["path"].as_str())
                .ok_or_else(Failure::internal)?;
            Some(format!("{}:{path}", cursor_digest(&cursor_binding, path)))
        } else {
            None
        };
        for row in &mut rows {
            row.as_object_mut()
                .ok_or_else(Failure::internal)?
                .remove("total");
        }
        Ok(json!({"items":rows, "total":total, "next_cursor":next_cursor}))
    }
}

fn cursor_digest(binding: &str, path: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(binding);
    digest.update(b"\0");
    digest.update(path);
    format!("{:x}", digest.finalize())
}

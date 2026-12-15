use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Failure, Operation, authority::READ, forest::tree};

const MAX_DASHBOARD_ROWS: u8 = 25;
const MAX_DASHBOARD_VIEW_SECONDS: i64 = 15;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Access {
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    scope: String,
    limit: u8,
}

impl Operation<'_> {
    fn authorize_dashboard_scope(&self, scope: &str) -> Result<i64, Failure> {
        if tixology::validate_path(scope).is_err() || !matches!(tree(scope), "task" | "spec") {
            return Err(Failure::bad_request("invalid dashboard scope"));
        }
        if self.mechanism != Some("nostr") {
            return Err(Failure::forbidden());
        }

        let mut deadline = self.req.now + MAX_DASHBOARD_VIEW_SECONDS;
        if !self.check_permission_with_deadline(
            tree(scope),
            scope,
            READ,
            false,
            Some(&mut deadline),
        )? || deadline <= self.req.now
        {
            return Err(Failure::forbidden());
        }
        Ok(deadline - self.req.now)
    }

    pub(super) fn dashboard_access(&self) -> Result<Value, Failure> {
        let Access { scope } = self.parse()?;
        let valid_for = self.authorize_dashboard_scope(&scope)?;
        Ok(json!({"version":1,"project":self.project,"scope":scope,
                  "browser_key":self.req.principal,"valid_for":valid_for}))
    }

    pub(super) fn dashboard_read(&self) -> Result<Value, Failure> {
        let Read { scope, limit } = self.parse()?;
        if !(1..=MAX_DASHBOARD_ROWS).contains(&limit) {
            return Err(Failure::bad_request("invalid dashboard row limit"));
        }
        let valid_for = self.authorize_dashboard_scope(&scope)?;
        let upper = format!(
            "{}0",
            scope.strip_suffix('/').ok_or_else(Failure::internal)?
        );
        let mut items = self.query(
            "SELECT id, path, title FROM nodes WHERE path >= ?1 AND path < ?2 ORDER BY path LIMIT ?3",
            &[json!(scope), json!(upper), json!(usize::from(limit) + 1)],
        )?;
        let has_more = items.len() > usize::from(limit);
        items.truncate(usize::from(limit));
        Ok(json!({"version":1,"project":self.project,"scope":scope,
                  "browser_key":self.req.principal,"valid_for":valid_for,"items":items,"has_more":has_more}))
    }
}

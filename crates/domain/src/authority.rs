use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Db, Failure, Operation, validate_id};

pub(super) const READ: u8 = 1;
pub(super) const WRITE: u8 = 2;
pub(super) const CLAIM: u8 = 4;
pub(super) const APPEND: u8 = 8;
pub(super) const SUGGEST: u8 = 16;
pub(super) const APPROVE: u8 = 32;
pub(super) const SECRETS_MANAGE: u8 = 64;
const MAX_DEPTH: u8 = 32;

pub(super) const ACTIONS: [(&str, u8); 7] = [
    ("read", READ),
    ("write", WRITE),
    ("claim", CLAIM),
    ("append", APPEND),
    ("suggest", SUGGEST),
    ("approve", APPROVE),
    ("secrets-manage", SECRETS_MANAGE),
];

// Walk from the relevant grant(s) toward the root. The bounded depth keeps
// unrelated grant trees out of the query and guards the recursion limit.
const LIVE_GRANTS: &str = "
WITH RECURSIVE lineage(leaf, id, parent_id, live, depth) AS (
    SELECT id, id, coalesce(parent_id, (SELECT parent_id FROM projected_grant_parents WHERE grant_id = grants.id)),
           revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1)
               AND recipient NOT IN (SELECT principal FROM revoked_keys),
           1
    FROM grants
    WHERE (recipient = ?2 AND (?3 IS NULL OR tree = ?3) AND (actions & ?4) = ?4
           AND (?5 IS NULL OR substr(?5, 1, length(branch)) = branch)) OR id = ?6
    UNION ALL
    SELECT l.leaf, g.id, coalesce(g.parent_id, (SELECT parent_id FROM projected_grant_parents WHERE grant_id = g.id)),
           l.live AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?1)
               AND g.recipient NOT IN (SELECT principal FROM revoked_keys),
           l.depth + 1
    FROM lineage l JOIN grants g ON l.parent_id = g.id
    WHERE l.live AND l.depth < 32
)
SELECT g.* FROM grants g JOIN lineage l ON g.id = l.leaf
WHERE l.parent_id IS NULL AND l.live
  AND (?7 = 0 OR (g.delegable = 1 AND coalesce(g.deployment_depth, g.depth) < 32))
ORDER BY CASE WHEN g.expires_at IS NULL THEN 0 ELSE 1 END, g.expires_at DESC, g.id
LIMIT CASE WHEN ?5 IS NULL AND ?6 IS NULL THEN -1 ELSE 1 END";

pub(super) fn permitted_for(
    db: &dyn Db,
    now: i64,
    principal: &str,
    tree: &str,
    path: &str,
    action: u8,
) -> Result<bool, Failure> {
    Ok(applicable_grant(db, now, principal, tree, path, action)?.is_some())
}

pub(super) fn applicable_grant(
    db: &dyn Db,
    now: i64,
    principal: &str,
    tree: &str,
    path: &str,
    action: u8,
) -> Result<Option<String>, Failure> {
    applicable_grant_with_delegation(db, now, principal, tree, path, action, false)
}

pub(super) fn applicable_grant_with_delegation(
    db: &dyn Db,
    now: i64,
    principal: &str,
    tree: &str,
    path: &str,
    action: u8,
    delegable: bool,
) -> Result<Option<String>, Failure> {
    db.query(
        LIVE_GRANTS,
        &[
            json!(now),
            json!(principal),
            json!(tree),
            json!(action),
            json!(path),
            Value::Null,
            json!(i64::from(delegable)),
        ],
    )
    .map_err(|_| Failure::internal())?
    .pop()
    .map(|row| {
        row["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(Failure::internal)
    })
    .transpose()
}

pub(super) fn recipient_reads(
    db: &dyn Db,
    now: i64,
    recipient: &str,
    tree: Option<&str>,
    path: Option<&str>,
) -> Result<Vec<Grant>, Failure> {
    db.query(
        LIVE_GRANTS,
        &[
            json!(now),
            json!(recipient),
            json!(tree),
            json!(READ),
            json!(path),
            Value::Null,
            json!(0),
        ],
    )
    .map_err(|_| Failure::internal())?
    .into_iter()
    .map(|row| serde_json::from_value::<Grant>(row).map_err(|_| Failure::internal()))
    .filter(|result| {
        !result
            .as_ref()
            .is_ok_and(|grant| grant.actions != READ || grant.delegable != 0)
    })
    .collect()
}

pub(super) fn scoped_actions(
    db: &dyn Db,
    now: i64,
    principal: &str,
) -> Result<Vec<(String, u8)>, Failure> {
    db.query(
        LIVE_GRANTS,
        &[
            json!(now),
            json!(principal),
            Value::Null,
            json!(0),
            Value::Null,
            Value::Null,
            json!(0),
        ],
    )
    .map_err(|_| Failure::internal())?
    .into_iter()
    .map(|row| {
        let branch = row["branch"].as_str().ok_or_else(Failure::internal)?;
        let actions = row["actions"].as_u64().ok_or_else(Failure::internal)? as u8;
        Ok((branch.to_owned(), actions))
    })
    .collect()
}

pub(super) fn has_review_overlap(db: &dyn Db, now: i64, principal: &str) -> Result<bool, Failure> {
    let branches = scoped_actions(db, now, principal)?;
    let mut readable = Vec::new();
    let mut reviewable = Vec::new();
    for (branch, actions) in &branches {
        if actions & READ != 0 {
            readable.push(branch);
        }
        if actions & (APPROVE | WRITE) != 0 {
            reviewable.push(branch);
        }
    }
    readable.sort_unstable();
    reviewable.sort_unstable();
    let mut readable = readable.into_iter().peekable();
    let mut reviewable = reviewable.into_iter().peekable();
    while let (Some(&read), Some(&review)) = (readable.peek(), reviewable.peek()) {
        if read.starts_with(review) || review.starts_with(read) {
            return Ok(true);
        }
        if read < review {
            readable.next();
        } else {
            reviewable.next();
        }
    }
    Ok(false)
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Grant {
    pub(super) id: String,
    pub(super) parent_id: Option<String>,
    pub(super) issuer: String,
    pub(super) recipient: String,
    pub(super) tree: String,
    pub(super) branch: String,
    pub(super) actions: u8,
    pub(super) expires_at: Option<i64>,
    pub(super) delegable: u8,
    pub(super) depth: u8,
    pub(super) deployment_depth: Option<u8>,
    pub(super) revoked_at: Option<i64>,
}

impl Grant {
    pub(super) fn can_delegate(&self) -> bool {
        self.delegable != 0 && self.deployment_depth.unwrap_or(self.depth) < MAX_DEPTH
    }

    pub(super) fn scope(&self) -> Value {
        let actions: Vec<_> = ACTIONS
            .iter()
            .filter_map(|(name, bit)| (self.actions & bit != 0).then_some(name))
            .collect();
        json!({"branch":self.branch, "actions":actions, "expires_at":self.expires_at, "delegable":self.can_delegate()})
    }

    pub(super) fn public(&self) -> Value {
        let actions: Vec<_> = ACTIONS
            .iter()
            .filter_map(|(name, bit)| (self.actions & bit != 0).then_some(name))
            .collect();
        json!({
            "id": self.id, "parent_id": self.parent_id, "issuer": self.issuer,
            "recipient": self.recipient, "tree": self.tree, "branch": self.branch,
            "actions": actions, "expires_at": self.expires_at,
            "delegable": self.delegable != 0, "depth": self.depth, "revoked_at": self.revoked_at
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootRecipient {
    recipient: String,
}

/// Parse and validate a recipient before allocating storage for a new project.
pub fn parse_root_recipient(body: &[u8]) -> Result<String, Failure> {
    let input: RootRecipient = crate::parse_body(body)?;
    validate_principal(&input.recipient)?;
    Ok(input.recipient)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantRequest {
    pub(super) id: String,
    pub(super) parent_id: String,
    pub(super) branch: String,
    pub(super) actions: Vec<String>,
    pub(super) tree: Option<String>,
    pub(super) expires_at: Option<i64>,
    pub(super) delegable: Option<bool>,
}

#[derive(Deserialize)]
struct Delegation {
    recipient: String,
    #[serde(flatten)]
    grant: GrantRequest,
}

impl Operation<'_> {
    pub(crate) fn management_root(
        &self,
        principal: &str,
        tree: &str,
    ) -> Result<Option<String>, Failure> {
        let branch = format!("/{tree}/");
        self.query(
            "SELECT g.id FROM grants g WHERE g.recipient=?1 AND g.tree=?2 AND g.branch=?3
             AND g.parent_id IS NULL AND coalesce(g.deployment_depth,g.depth)=1 AND g.delegable=1
             AND (g.actions & 1)=1
             AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>?4)
             AND NOT EXISTS (SELECT 1 FROM projected_grant_parents p WHERE p.grant_id=g.id)
             AND NOT EXISTS (SELECT 1 FROM revoked_keys r WHERE r.principal=g.recipient)
             ORDER BY g.id LIMIT 1",
            &[
                json!(principal),
                json!(tree),
                json!(branch),
                json!(self.req.now),
            ],
        )?
        .pop()
        .map(|row| {
            row["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(Failure::internal)
        })
        .transpose()
    }

    pub(super) fn key_revoked(&self, key: &str) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "SELECT principal FROM revoked_keys WHERE principal = ?1",
                &[json!(key)],
            )?
            .is_empty())
    }

    pub(super) fn permitted(&self, tree: &str, path: &str, action: u8) -> Result<bool, Failure> {
        self.check_permission(tree, path, action, true)
    }

    pub(super) fn check_permission(
        &self,
        tree: &str,
        path: &str,
        action: u8,
        audit_mutation: bool,
    ) -> Result<bool, Failure> {
        self.check_permission_with_deadline(tree, path, action, audit_mutation, None)
    }

    pub(super) fn check_rdf_validation_permission(
        &self,
        tree: &str,
        path: &str,
        action: u8,
        audit_mutation: bool,
        deadline: &mut i64,
    ) -> Result<bool, Failure> {
        self.check_permission_with_deadline(tree, path, action, audit_mutation, Some(deadline))
    }

    pub(super) fn check_permission_with_deadline(
        &self,
        tree: &str,
        path: &str,
        action: u8,
        audit_mutation: bool,
        deadline: Option<&mut i64>,
    ) -> Result<bool, Failure> {
        if let Some(grant) = applicable_grant(
            self.db,
            self.req.now,
            &self.req.principal,
            tree,
            path,
            action,
        )? {
            if audit_mutation && matches!(action, WRITE | APPEND) {
                self.audit_mutation(
                    if action == WRITE { "write" } else { "append" },
                    path,
                    &grant,
                )?;
            }
            if let Some(deadline) = deadline {
                self.cap_permission_deadline(&grant, deadline)?;
            }
            return Ok(true);
        }
        if action != READ {
            return Ok(false);
        }
        let reads = self.pool_reads(Some(tree), Some(path))?;
        let Some(grant) = reads.first() else {
            return Ok(false);
        };
        if let Some(deadline) = deadline {
            self.cap_permission_deadline(&grant.id, deadline)?;
        }
        Ok(true)
    }

    pub(super) fn cap_permission_deadline(
        &self,
        grant_id: &str,
        deadline: &mut i64,
    ) -> Result<(), Failure> {
        // The grant was authorized in this transaction. Follow the same
        // bounded lineage, including projected deployment parents.
        let row = self
            .query(
                "WITH RECURSIVE lineage(parent_id, expires_at, depth) AS (
                 SELECT coalesce(g.parent_id, p.parent_id), g.expires_at, 1
                 FROM grants g LEFT JOIN projected_grant_parents p ON p.grant_id = g.id
                 WHERE g.id = ?1
                 UNION ALL
                 SELECT coalesce(g.parent_id, p.parent_id), g.expires_at, l.depth + 1
                 FROM lineage l JOIN grants g ON g.id = l.parent_id
                 LEFT JOIN projected_grant_parents p ON p.grant_id = g.id
                 WHERE l.depth < 32
             )
             SELECT min(expires_at) AS expiry FROM lineage
             HAVING count(*) FILTER (WHERE parent_id IS NULL) = 1",
                &[json!(grant_id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let expiry: Option<i64> =
            serde_json::from_value(row["expiry"].clone()).map_err(|_| Failure::internal())?;
        if let Some(expiry) = expiry {
            *deadline = (*deadline).min(expiry);
        }
        Ok(())
    }

    pub(super) fn permitted_for(
        &self,
        principal: &str,
        tree: &str,
        path: &str,
        action: u8,
    ) -> Result<bool, Failure> {
        permitted_for(self.db, self.req.now, principal, tree, path, action)
    }

    pub(super) fn effective_grants(&self) -> Result<Vec<Grant>, Failure> {
        self.query(
            LIVE_GRANTS,
            &[
                json!(self.req.now),
                json!(self.req.principal),
                Value::Null,
                json!(0),
                Value::Null,
                Value::Null,
                json!(0),
            ],
        )?
        .into_iter()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .collect()
    }

    pub(super) fn read_branches(&self) -> Result<Vec<String>, Failure> {
        let mut branches = self
            .query(
                LIVE_GRANTS,
                &[
                    json!(self.req.now),
                    json!(self.req.principal),
                    Value::Null,
                    json!(READ),
                    Value::Null,
                    Value::Null,
                    json!(0),
                ],
            )?
            .into_iter()
            .map(|row| {
                row["branch"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(Failure::internal)
            })
            .collect::<Result<Vec<_>, _>>()?;
        branches.extend(
            self.pool_reads(None, None)?
                .into_iter()
                .map(|grant| grant.branch),
        );
        Ok(branches)
    }

    pub(super) fn pool_reads(
        &self,
        tree: Option<&str>,
        path: Option<&str>,
    ) -> Result<Vec<Grant>, Failure> {
        crate::pools::pool_reads(
            self.db,
            self.req.now,
            &self.req.principal,
            tree,
            path,
            self.evidence,
        )?
        .into_iter()
        .map(|(grant, binding)| {
            self.audit_pool("read", &grant.recipient, Some(&grant.id), Some(&binding.id))?;
            Ok(grant)
        })
        .collect()
    }

    pub(super) fn live_grant(&self, id: &str) -> Result<Option<Grant>, Failure> {
        self.query(
            LIVE_GRANTS,
            &[
                json!(self.req.now),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                json!(id),
                json!(0),
            ],
        )?
        .pop()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .transpose()
    }

    pub(super) fn delegable_parent(
        &self,
        path: &str,
        action: u8,
    ) -> Result<Option<String>, Failure> {
        self.query(
            LIVE_GRANTS,
            &[
                json!(self.req.now),
                json!(self.req.principal),
                json!(crate::forest::tree(path)),
                json!(action),
                json!(path),
                Value::Null,
                json!(1),
            ],
        )?
        .pop()
        .map(|row| {
            row["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(Failure::internal)
        })
        .transpose()
    }

    fn insert_grant(&self, grant: &Grant) -> Result<(), Failure> {
        let inserted = self.query(
            "INSERT INTO grants (id, parent_id, issuer, recipient, tree, branch, actions,
                                 expires_at, delegable, depth)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO NOTHING RETURNING id",
            &[
                json!(grant.id),
                json!(grant.parent_id),
                json!(grant.issuer),
                json!(grant.recipient),
                json!(grant.tree),
                json!(grant.branch),
                json!(grant.actions),
                json!(grant.expires_at),
                json!(grant.delegable),
                json!(grant.depth),
            ],
        )?;
        if inserted.is_empty() {
            return Err(Failure::new(409, "grant ID already exists"));
        }
        Ok(())
    }

    pub(super) fn issue_roots(&self, recover: bool) -> Result<Value, Failure> {
        if crate::deployment::owns_project(self.db)? {
            return if recover {
                Err(Failure::forbidden())
            } else {
                crate::deployment::bootstrap(self)
            };
        }
        self.require_operator()?;
        let recipient = parse_root_recipient(&self.req.body)?;
        if self.key_revoked(&recipient)? {
            return Err(Failure::forbidden());
        }

        let generation = if recover {
            // Retire prior roots in place. Their descendants keep their original
            // parent pointers and never inherit authority from the replacement.
            let bootstrapped = !self
                .query(
                    "SELECT id FROM grants WHERE id = 'root-task' AND parent_id IS NULL",
                    &[],
                )?
                .is_empty();
            if !bootstrapped {
                return Err(Failure::new(
                    409,
                    "project must be bootstrapped before recovery",
                ));
            }
            self.query(
                "UPDATE grants SET revoked_at = ?1 WHERE parent_id IS NULL AND revoked_at IS NULL",
                &[json!(self.req.now)],
            )?;
            format!("-{}", self.req.event_id)
        } else {
            String::new()
        };

        let roots = [
            (
                "task",
                READ | WRITE | CLAIM | SUGGEST | APPROVE | SECRETS_MANAGE,
            ),
            ("spec", READ | WRITE | SUGGEST | APPROVE),
            ("history", READ | APPEND),
        ];
        let mut grants = Vec::with_capacity(roots.len());
        for (tree, actions) in roots {
            let grant = Grant {
                id: format!("root-{tree}{generation}"),
                parent_id: None,
                issuer: self.req.principal.clone(),
                recipient: recipient.clone(),
                tree: tree.to_owned(),
                branch: format!("/{tree}/"),
                actions,
                expires_at: None,
                delegable: 1,
                depth: 1,
                deployment_depth: None,
                revoked_at: None,
            };
            self.insert_grant(&grant)?;
            grants.push(grant.public());
        }
        if recover {
            self.release_unclaimable_leases(
                "SELECT id FROM grants WHERE parent_id IS NULL AND revoked_at = ?2",
                json!(self.req.now),
            )?;
        }
        Ok(json!({"grants": grants}))
    }

    pub(super) fn delegate(&self) -> Result<Value, Failure> {
        let input: Delegation = self.parse()?;
        self.delegate_grant(input.grant, &input.recipient)
    }

    pub(super) fn delegate_grant(
        &self,
        input: GrantRequest,
        recipient: &str,
    ) -> Result<Value, Failure> {
        validate_id(&input.id)?;
        validate_id(&input.parent_id)?;
        if crate::deployment::reserved_id(&input.id)
            || ["root-task", "root-spec", "root-history"]
                .iter()
                .any(|root| {
                    &input.id == root
                        || input
                            .id
                            .strip_prefix(root)
                            .is_some_and(|suffix| suffix.starts_with('-'))
                })
        {
            return Err(Failure::bad_request(
                "grant ID is reserved for project roots",
            ));
        }
        let pool = recipient.strip_prefix("pool:");
        if let Some(name) = pool {
            validate_id(name)?;
        } else {
            validate_principal(recipient)?;
        }
        // Reuse the baseline's exact canonical path validation.
        tixology::Node {
            id: input.id.clone(),
            path: input.branch.clone(),
            title: "Grant".into(),
        }
        .validate()
        .map_err(|error| Failure::bad_request(error.to_string()))?;
        let tree = crate::forest::tree(&input.branch);
        if input.tree.as_deref().is_some_and(|value| value != tree) {
            return Err(Failure::bad_request("tree must match the grant branch"));
        }
        let actions = action_mask(&input.actions)?;
        if pool.is_some() && (actions != READ || input.delegable != Some(false)) {
            return Err(Failure::bad_request(
                "pools require a nondelegable read grant",
            ));
        }

        let parent = self
            .live_grant(&input.parent_id)?
            .ok_or_else(Failure::forbidden)?;
        let expires_at = input.expires_at.or(parent.expires_at);
        let depth = parent.deployment_depth.unwrap_or(parent.depth);
        if parent.recipient != self.req.principal
            || parent.delegable == 0
            || depth >= MAX_DEPTH
            || parent.tree != tree
            || !input.branch.starts_with(&parent.branch)
            || (parent.actions & actions) != actions
            || expires_at.is_some_and(|value| value <= self.req.now)
            || parent
                .expires_at
                .zip(expires_at)
                .is_some_and(|(parent, child)| child > parent)
            || self.key_revoked(recipient)?
        {
            return Err(Failure::forbidden());
        }

        let grant = Grant {
            id: input.id,
            parent_id: Some(input.parent_id),
            issuer: self.req.principal.clone(),
            recipient: recipient.into(),
            tree: tree.into(),
            branch: input.branch,
            actions,
            expires_at,
            delegable: u8::from(input.delegable.unwrap_or(true)),
            depth: depth + 1,
            deployment_depth: None,
            revoked_at: None,
        };
        if self.req.route == "/grants?replay=exact"
            && let Some(existing) = self.live_grant(&grant.id)?
        {
            if existing == grant {
                return Ok(existing.public());
            }
            return Err(Failure::new(409, "grant ID already exists"));
        }
        self.insert_grant(&grant)?;
        self.audit_mutation("delegate", &grant.id, &parent.id)?;
        if pool.is_some() {
            self.audit_pool("grant", recipient, Some(&grant.id), None)?;
        }
        Ok(grant.public())
    }

    pub(super) fn revoke_grant(&self, id: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        validate_id(id)?;
        if crate::deployment::reserved_id(id) {
            return Err(Failure::forbidden());
        }
        let allowed = (self.req.principal == self.req.operator
            && !crate::deployment::owns_project(self.db)?)
            || !self
                .query(
                    "WITH RECURSIVE lineage(id, parent_id, issuer, depth) AS (
                 SELECT id, parent_id, issuer, 1 FROM grants WHERE id = ?1
                 UNION ALL
                 SELECT g.id, g.parent_id, g.issuer, l.depth + 1
                 FROM lineage l JOIN grants g ON l.parent_id = g.id WHERE l.depth < 32
             )
             SELECT id FROM lineage WHERE parent_id IS NOT NULL AND issuer = ?2 LIMIT 1",
                    &[json!(id), json!(self.req.principal)],
                )?
                .is_empty();
        if !allowed {
            return Err(Failure::forbidden());
        }
        let rows = self.query(
            "UPDATE grants SET revoked_at = coalesce(revoked_at, ?2) WHERE id = ?1 RETURNING revoked_at, recipient",
            &[json!(id), json!(self.req.now)],
        )?;
        let row = rows
            .first()
            .ok_or_else(|| Failure::new(404, "grant not found"))?;
        self.release_unclaimable_leases("SELECT id FROM grants WHERE id = ?2", json!(id))?;
        if let Some(recipient) = row["recipient"]
            .as_str()
            .filter(|recipient| recipient.starts_with("pool:"))
        {
            self.audit_pool("revoke", recipient, Some(id), None)?;
        }
        Ok(json!({"id": id, "revoked_at": row["revoked_at"]}))
    }

    pub(super) fn revoke_key(&self, key: &str) -> Result<Value, Failure> {
        crate::deployment::require_legacy_authority(self.db)?;
        self.require_operator()?;
        self.parse_empty()?;
        validate_principal(key)?;
        if key == self.req.operator {
            return Err(Failure::bad_request(
                "cannot revoke the configured operator",
            ));
        }
        self.query(
            "INSERT INTO revoked_keys (principal, revoked_at) VALUES (?1, ?2)
             ON CONFLICT(principal) DO NOTHING",
            &[json!(key), json!(self.req.now)],
        )?;
        self.release_unclaimable_leases(
            "SELECT id FROM grants WHERE recipient = ?2 AND tree = 'task'",
            json!(key),
        )?;
        Ok(json!({"principal": key, "revoked": true}))
    }

    pub(super) fn revoke_handoff_grants(&self, task_id: &str) -> Result<(), Failure> {
        self.query(
            "UPDATE grants SET revoked_at = ?2
             WHERE revoked_at IS NULL AND id IN (
                 SELECT grant_id FROM task_handoff_grants WHERE task_id = ?1
             )",
            &[json!(task_id), json!(self.req.now)],
        )?;
        self.release_unclaimable_leases(
            "SELECT grant_id FROM task_handoff_grants WHERE task_id = ?2",
            json!(task_id),
        )
    }

    pub(super) fn release_unclaimable_leases(
        &self,
        affected: &str,
        scope: Value,
    ) -> Result<(), Failure> {
        release_unclaimable_leases(self.db, self.req.now, affected, scope)
    }

    fn require_operator(&self) -> Result<(), Failure> {
        if self.req.principal == self.req.operator {
            return Ok(());
        }
        Err(Failure::forbidden())
    }
}

pub fn is_nostr_principal(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn validate_principal(principal: &str) -> Result<(), Failure> {
    let key = principal
        .strip_prefix("jwt:")
        .or_else(|| principal.strip_prefix("spiffe:"))
        .unwrap_or(principal);
    if !is_nostr_principal(key) {
        return Err(Failure::bad_request(
            "expected a lowercase hex Nostr public key, JWT principal, or SPIFFE principal",
        ));
    }
    Ok(())
}

// The seed selects affected grants, including retired ones. A lease can
// only lose claim authority through a matching grant in this subtree.
pub(super) fn release_unclaimable_leases(
    db: &dyn Db,
    now: i64,
    affected: &str,
    scope: Value,
) -> Result<(), Failure> {
    let candidates = db
        .query(
            &format!(
                "WITH RECURSIVE affected(id, recipient, branch) AS (
                     SELECT id, recipient, branch FROM grants
                     WHERE id IN ({affected}) AND tree = 'task' AND (actions & ?3) != 0
                     UNION
                     SELECT g.id, g.recipient, g.branch
                     FROM affected a JOIN grants g ON g.parent_id = a.id
                     WHERE (g.actions & ?3) != 0
                     UNION
                     SELECT g.id, g.recipient, g.branch
                     FROM affected a JOIN projected_grant_parents p ON p.parent_id = a.id
                     JOIN grants g ON g.id = p.grant_id
                     WHERE (g.actions & ?3) != 0
                 )
                 SELECT DISTINCT l.task_id, l.owner, n.path, trust.worker
                 FROM affected a CROSS JOIN task_leases l
                       ON l.owner = a.recipient OR l.owner IN (
                           SELECT session FROM claim_eligibility_sessions WHERE worker = a.recipient
                       )
                 JOIN nodes n ON n.id = l.task_id
                 LEFT JOIN claim_eligibility_acquisitions bound ON bound.generation = l.generation
                 LEFT JOIN claim_eligibility_sessions trust ON trust.session = bound.session
                 WHERE l.expires_at > ?1 AND substr(n.path, 1, length(a.branch)) = a.branch"
            ),
            &[json!(now), scope, json!(CLAIM)],
        )
        .map_err(|_| Failure::internal())?;
    for lease in candidates {
        let owner = lease["owner"].as_str().ok_or_else(Failure::internal)?;
        let path = lease["path"].as_str().ok_or_else(Failure::internal)?;
        let trusted_worker = match lease["worker"].as_str() {
            Some(worker) => permitted_for(db, now, worker, "task", path, CLAIM)?,
            None => true,
        };
        if !trusted_worker || !permitted_for(db, now, owner, "task", path, CLAIM)? {
            db.query(
                "DELETE FROM task_leases WHERE task_id = ?1",
                &[lease["task_id"].clone()],
            )
            .map_err(|_| Failure::internal())?;
        }
    }
    Ok(())
}

pub(super) fn action_mask(actions: &[String]) -> Result<u8, Failure> {
    let mask = actions.iter().try_fold(0, |mask, action| {
        let bit = ACTIONS
            .iter()
            .find_map(|(name, bit)| (name == action).then_some(bit))
            .ok_or_else(|| Failure::bad_request("unknown grant action"))?;
        if mask & bit != 0 {
            return Err(Failure::bad_request("duplicate grant action"));
        }
        Ok(mask | bit)
    })?;
    if mask == 0 {
        return Err(Failure::bad_request("grant requires at least one action"));
    }
    Ok(mask)
}

#[cfg(test)]
pub(crate) mod rdf_validation_tests;

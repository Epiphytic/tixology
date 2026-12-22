use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    Db, Failure, Operation,
    authority::{Grant, READ, is_nostr_principal, validate_principal},
    validate_id,
};

const MAX_MATCHES: usize = 64;
const MAX_CLAIMS: usize = 16;
const MAX_VALUES: usize = 256;
const MAX_FIELD_BYTES: usize = 512;
const MAX_SPIFFE_ID_BYTES: usize = 2048;

/// The host constructs this only from a verified API credential.
/// OIDC claims must be complete arrays of strings controlled by the issuer.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PoolEvidence {
    Oidc {
        issuer: String,
        audience: String,
        groups: BTreeMap<String, Vec<String>>,
    },
    Spiffe {
        id: String,
    },
}

impl PoolEvidence {
    fn mechanism(&self) -> &'static str {
        match self {
            Self::Oidc { .. } => "oidc",
            Self::Spiffe { .. } => "spiffe",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindingRequest {
    id: String,
    pool: String,
    membership: Membership,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Membership {
    Oidc {
        issuer: String,
        audience: String,
        claim: String,
        value: String,
    },
    Spiffe {
        id: String,
    },
}

#[derive(Deserialize)]
pub(super) struct PoolBinding {
    pub(super) id: String,
    pub(super) recipient: String,
}

fn valid_field(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_FIELD_BYTES && !value.chars().any(char::is_control)
}

fn spiffe_domain(id: &str) -> Option<&str> {
    if id.len() > MAX_SPIFFE_ID_BYTES {
        return None;
    }
    let rest = id.strip_prefix("spiffe://")?;
    let (domain, path) = rest.split_once('/').unwrap_or((rest, ""));
    if domain.is_empty()
        || domain.len() > 255
        || !domain.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        })
        || (rest.contains('/')
            && path.split('/').any(|segment| {
                segment.is_empty()
                    || matches!(segment, "." | "..")
                    || !segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')
                    })
            }))
    {
        return None;
    }
    Some(domain)
}

pub(super) fn matching_bindings(
    db: &dyn Db,
    principal: &str,
    evidence: Option<&PoolEvidence>,
) -> Result<Vec<PoolBinding>, Failure> {
    // Exact issuer and audience comparisons are part of the indexed binding
    // lookup. Cap input independently of the verifier to bound persisted watches.
    let (kind, issuer, audience, terms) = match evidence {
        Some(PoolEvidence::Oidc {
            issuer,
            audience,
            groups,
        }) if principal
            .strip_prefix("jwt:")
            .is_some_and(is_nostr_principal)
            && valid_field(issuer)
            && valid_field(audience)
            && groups.len() <= MAX_CLAIMS =>
        {
            if groups.values().map(Vec::len).sum::<usize>() > MAX_VALUES {
                return Ok(Vec::new());
            }
            let terms: Vec<_> = groups
                .iter()
                .filter(|(claim, values)| {
                    valid_field(claim) && values.iter().all(|v| valid_field(v))
                })
                .flat_map(|(claim, values)| values.iter().map(move |value| [claim.as_str(), value]))
                .collect();
            ("oidc", issuer.as_str(), audience.as_str(), terms)
        }
        Some(PoolEvidence::Spiffe { id })
            if principal
                .strip_prefix("spiffe:")
                .is_some_and(is_nostr_principal) =>
        {
            let Some(domain) = spiffe_domain(id) else {
                return Ok(Vec::new());
            };
            ("spiffe", domain, "", vec![["", id]])
        }
        _ => return Ok(Vec::new()),
    };
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    let rows = db
        .query(
            "WITH terms AS (
                 SELECT DISTINCT value->>0 AS claim, value->>1 AS member FROM json_each(?4)
             )
             SELECT b.id, b.recipient
             FROM terms t CROSS JOIN pool_bindings b
               ON b.claim = t.claim AND b.value = t.member
             WHERE b.kind = ?1 AND b.issuer = ?2 AND b.audience = ?3
               AND b.removed_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal = ?6)
             LIMIT ?5",
            &[
                json!(kind),
                json!(issuer),
                json!(audience),
                json!(serde_json::to_string(&terms).map_err(|_| Failure::internal())?),
                json!(MAX_MATCHES + 1),
                json!(principal),
            ],
        )
        .map_err(|_| Failure::internal())?;
    if rows.len() > MAX_MATCHES {
        return Ok(Vec::new());
    }
    rows.into_iter()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .collect()
}

pub(super) fn pool_reads(
    db: &dyn Db,
    now: i64,
    principal: &str,
    tree: Option<&str>,
    path: Option<&str>,
    evidence: Option<&PoolEvidence>,
) -> Result<Vec<(Grant, PoolBinding)>, Failure> {
    let mut reads = Vec::new();
    for binding in matching_bindings(db, principal, evidence)? {
        let grants = crate::authority::recipient_reads(db, now, &binding.recipient, tree, path)?;
        if path.is_some() && !grants.is_empty() {
            let grant = grants.into_iter().next().ok_or_else(Failure::internal)?;
            return Ok(vec![(grant, binding)]);
        }
        reads.extend(grants.into_iter().map(|grant| {
            (
                grant,
                PoolBinding {
                    id: binding.id.clone(),
                    recipient: binding.recipient.clone(),
                },
            )
        }));
    }
    Ok(reads)
}

impl Operation<'_> {
    pub(super) fn require_project_administrator(&self) -> Result<(), Failure> {
        self.project_administrator_grants().map(|_| ())
    }

    pub(super) fn project_administrator_deadline(&self) -> Result<Option<i64>, Failure> {
        let mut deadline = i64::MAX;
        for grant in self.project_administrator_grants()? {
            self.cap_permission_deadline(&grant, &mut deadline)?;
        }
        Ok((deadline < i64::MAX).then_some(deadline))
    }

    pub(super) fn project_administrator_grants(&self) -> Result<Vec<String>, Failure> {
        if self.req.principal == self.req.operator && !crate::deployment::owns_project(self.db)? {
            return Ok(Vec::new());
        }
        let grants = self.effective_grants()?;
        let roots = [
            (
                "/task/",
                READ | crate::authority::WRITE | crate::authority::CLAIM,
            ),
            ("/spec/", READ | crate::authority::WRITE),
            ("/history/", READ | crate::authority::APPEND),
        ];
        let mut selected = Vec::with_capacity(roots.len());
        for (branch, actions) in roots {
            let grant = grants
                .iter()
                .filter(|grant| {
                    grant.tree == crate::forest::tree(branch)
                        && grant.branch == branch
                        && grant.actions & actions == actions
                        && grant.parent_id.is_none()
                        && grant.deployment_depth.unwrap_or(grant.depth) == 1
                        && grant.can_delegate()
                })
                .max_by_key(|grant| grant.expires_at.unwrap_or(i64::MAX))
                .ok_or_else(Failure::forbidden)?;
            selected.push(grant.id.clone());
        }
        Ok(selected)
    }

    pub(super) fn add_pool_binding(&self) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        let input: BindingRequest = self.parse()?;
        validate_id(&input.id)?;
        validate_id(&input.pool)?;
        let (kind, issuer, audience, claim, value) = match &input.membership {
            Membership::Oidc {
                issuer,
                audience,
                claim,
                value,
            } if issuer.starts_with("https://")
                && !issuer.chars().any(char::is_whitespace)
                && [issuer, audience, claim, value]
                    .into_iter()
                    .all(|part| valid_field(part)) =>
            {
                (
                    "oidc",
                    issuer.as_str(),
                    audience.as_str(),
                    claim.as_str(),
                    value.as_str(),
                )
            }
            Membership::Spiffe { id } => (
                "spiffe",
                spiffe_domain(id).ok_or_else(|| Failure::bad_request("invalid SPIFFE ID"))?,
                "",
                "",
                id.as_str(),
            ),
            _ => return Err(Failure::bad_request("invalid pool membership binding")),
        };
        let recipient = format!("pool:{}", input.pool);
        let rows = self.query(
            "INSERT INTO pool_bindings(id, recipient, kind, issuer, audience, claim, value)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO NOTHING RETURNING id",
            &[
                json!(input.id),
                json!(recipient),
                json!(kind),
                json!(issuer),
                json!(audience),
                json!(claim),
                json!(value),
            ],
        )?;
        if rows.is_empty() {
            return Err(Failure::new(409, "pool binding ID already exists"));
        }
        self.audit_pool("bind", &recipient, None, Some(&input.id))?;
        Ok(json!({"id": input.id, "recipient": recipient}))
    }

    pub(super) fn remove_pool_binding(&self, id: &str) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        self.parse_empty()?;
        validate_id(id)?;
        let Some(row) = self
            .query(
                "UPDATE pool_bindings SET removed_at = coalesce(removed_at, ?2)
             WHERE id = ?1 RETURNING recipient, removed_at",
                &[json!(id), json!(self.req.now)],
            )?
            .pop()
        else {
            return Err(Failure::new(404, "pool binding not found"));
        };
        let recipient = row["recipient"].as_str().ok_or_else(Failure::internal)?;
        self.audit_pool("remove", recipient, None, Some(id))?;
        Ok(json!({"id": id, "removed_at": row["removed_at"]}))
    }

    pub(super) fn disable_principal(&self, principal: &str) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        self.parse_empty()?;
        validate_principal(principal)?;
        if principal == self.req.principal || principal == self.req.operator {
            return Err(Failure::bad_request(
                "cannot disable the acting administrator or configured operator",
            ));
        }
        self.query(
            "INSERT INTO revoked_keys (principal, revoked_at) VALUES (?1, ?2)
             ON CONFLICT(principal) DO NOTHING",
            &[json!(principal), json!(self.req.now)],
        )?;
        self.release_unclaimable_leases(
            "SELECT id FROM grants WHERE recipient = ?2 AND tree = 'task'",
            json!(principal),
        )?;
        self.audit_pool("disable", principal, None, None)?;
        Ok(json!({"principal": principal, "disabled": true}))
    }

    pub(super) fn audit_mutation(
        &self,
        action: &'static str,
        target: &str,
        grant: &str,
    ) -> Result<(), Failure> {
        let federated = match self.mechanism {
            Some(mechanism) => matches!(mechanism, "oidc_dpop" | "x509_svid"),
            None => self.evidence.is_some(),
        };
        if federated
            && !self.req.is_read_only()
            && self.audited_mutations.borrow_mut().insert((
                action,
                target.to_owned(),
                grant.to_owned(),
            ))
        {
            self.audit_pool(action, target, Some(grant), None)?;
        }
        Ok(())
    }

    pub(super) fn audit_pool(
        &self,
        action: &str,
        target: &str,
        grant: Option<&str>,
        binding: Option<&str>,
    ) -> Result<(), Failure> {
        self.query(
            "INSERT INTO pool_audit(at, actor, action, target, grant_id, binding_id, mechanism)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(actor, grant_id, binding_id, mechanism) WHERE action = 'read'
             DO UPDATE SET at = excluded.at
             WHERE excluded.at > pool_audit.at",
            &[
                json!(self.req.now),
                json!(self.req.principal),
                json!(action),
                json!(target),
                json!(grant),
                json!(binding),
                json!(
                    self.mechanism
                        .or_else(|| self.evidence.map(PoolEvidence::mechanism))
                        .unwrap_or_else(|| {
                            if is_nostr_principal(&self.req.principal) {
                                "nostr"
                            } else if self.req.principal.starts_with("spiffe:") {
                                "spiffe"
                            } else {
                                "jwt"
                            }
                        })
                ),
            ],
        )?;
        Ok(())
    }
}

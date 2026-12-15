//! Delivery policy for attributable, authorized memory metadata.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Criticality, MAX_NEW, MemoryLifetime, MemoryScope, credential_free, memory_not_found};
use crate::{Failure, Operation, validate_id};

const DAY: u64 = 86_400;
const MAX_IDS: usize = 64;
const DEFAULT_PAGE: usize = 64;
const MAX_PAGE: usize = 256;
const SCAN: usize = 4096;

// Scope postings are held in the memory row. Test intersections without
// selecting text or treating file names as authorization paths. Recheck
// dynamic lifetime and exact authorized anchors before returning a cursor.
const CANDIDATES: &str = "
SELECT m.id, m.scope, m.lifetime, m.binding_epoch, m.criticality, m.meaningful_revision,
       m.published_at, m.meaningful_at, m.new_until, m.origin_session, m.revision_session
FROM knowledge_memory m
WHERE m.id > ?1
  AND (?2 IS NULL OR m.id IN (SELECT value FROM json_each(?2)))
  AND m.disposition = 'published' AND m.ended_at IS NULL AND m.pruned_at IS NULL
  AND (m.expires_at IS NULL OR m.expires_at > ?3)
  AND m.published_at BETWEEN 0 AND ?3 AND m.meaningful_at BETWEEN m.published_at AND ?3
  AND m.meaningful_revision > 0
  AND m.origin_session <> ?4 AND m.revision_session <> ?4
  AND m.scope ->> '$.project' = ?5
  AND NOT EXISTS (
      SELECT 1 FROM json_each(m.scope) needed
      WHERE needed.type = 'array' AND json_array_length(needed.value) > 0
        AND NOT EXISTS (
            SELECT 1 FROM json_each(needed.value) wanted
            JOIN json_each(json_extract(?6, '$.' || needed.key)) supplied ON supplied.value = wanted.value
        )
  )
  AND NOT EXISTS (
      SELECT 1 FROM json_each(m.scope, '$.tickets') anchor
      LEFT JOIN nodes ticket ON ticket.id = anchor.value AND substr(ticket.path, 1, 6) = '/task/'
      WHERE NOT EXISTS (SELECT 1 FROM json_each(?7) readable
                        WHERE substr(ticket.path, 1, length(readable.value)) = readable.value)
  )
  AND NOT EXISTS (
      SELECT 1 FROM json_each(m.scope, '$.phases') anchor
      LEFT JOIN workflow_phases phase ON phase.id = anchor.value
      WHERE NOT EXISTS (SELECT 1 FROM json_each(?7) readable
                        WHERE substr(phase.path, 1, length(readable.value)) = readable.value)
  )
  AND (
      EXISTS (SELECT 1 FROM json_each(m.scope, '$.tickets'))
      OR EXISTS (SELECT 1 FROM json_each(m.scope, '$.phases'))
      OR EXISTS (SELECT 1 FROM json_each(?7) WHERE value = '/task/')
  )
ORDER BY m.id LIMIT ?8";

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Policy {
    threshold: u64,
    decay_per_day: u64,
    brand_new_seconds: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            threshold: 30,
            decay_per_day: 5,
            brand_new_seconds: 3600,
        }
    }
}

impl Policy {
    fn valid(self) -> bool {
        (1..=100).contains(&self.threshold)
            && (1..=100).contains(&self.decay_per_day)
            && self.brand_new_seconds <= DAY
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    scope: MemoryScope,
    ids: Option<Vec<String>>,
    after: Option<String>,
    page_size: Option<usize>,
    #[serde(default)]
    policy: Policy,
}

#[derive(Deserialize)]
struct Metadata {
    id: String,
    scope: String,
    lifetime: String,
    binding_epoch: i64,
    criticality: Criticality,
    published_at: i64,
    meaningful_revision: i64,
    meaningful_at: i64,
    new_until: Option<i64>,
    origin_session: String,
    revision_session: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    Critical,
    BrandNew,
    ExplicitNew,
    ScoreThreshold,
}

#[derive(Debug, Serialize)]
struct Candidate {
    id: String,
    criticality: Criticality,
    meaningful_revision: i64,
    meaningful_at: i64,
    origin_session: String,
    revision_session: String,
    score: u64,
    rank: u64,
    reason: Reason,
}

fn decision(
    criticality: Criticality,
    published_at: i64,
    meaningful_at: i64,
    new_until: Option<i64>,
    now: i64,
    policy: Policy,
) -> Option<(u64, u64, Reason)> {
    if published_at < 0 || meaningful_at < published_at || now < meaningful_at {
        return None;
    }
    let base: u64 = match criticality {
        Criticality::Critical => 100,
        Criticality::High => 80,
        Criticality::Medium => 60,
        Criticality::Low => 40,
    };
    let elapsed = (now - meaningful_at) as u64;
    let score = base.saturating_sub(elapsed.saturating_mul(policy.decay_per_day) / DAY);
    let (band, reason) = if criticality == Criticality::Critical {
        (2, Reason::Critical)
    } else if ((now - published_at) as u64) < policy.brand_new_seconds {
        (1, Reason::BrandNew)
    } else if new_until
        .is_some_and(|until| now < until && until <= published_at.saturating_add(MAX_NEW))
    {
        (1, Reason::ExplicitNew)
    } else if score >= policy.threshold {
        (0, Reason::ScoreThreshold)
    } else {
        return None;
    };
    Some((score, band * 100 + score, reason))
}

impl Operation<'_> {
    pub(crate) fn memory_eligibility(&self) -> Result<Value, Failure> {
        let (mut input, session): (Query, _) = self.parse_memory_session()?;
        let session =
            session.ok_or_else(|| Failure::bad_request("memory session proof required"))?;
        input.scope.bind(self.project)?;
        if input.scope.tickets.is_empty()
            && input.scope.phases.is_empty()
            && input.scope.files.is_empty()
        {
            return Err(Failure::bad_request(
                "memory eligibility requires a ticket, phase or file scope",
            ));
        }
        let page = input.page_size.unwrap_or(DEFAULT_PAGE);
        if !input.policy.valid()
            || !(1..=MAX_PAGE).contains(&page)
            || input
                .after
                .as_ref()
                .is_some_and(|after| validate_id(after).is_err() || !credential_free(after))
            || input.ids.as_ref().is_some_and(|ids| {
                input.after.is_some()
                    || input.page_size.is_some()
                    || ids.len() > MAX_IDS
                    || ids
                        .iter()
                        .any(|id| validate_id(id).is_err() || !credential_free(id))
            })
        {
            return Err(Failure::bad_request("invalid memory eligibility options"));
        }
        self.readable_memory_paths(&input.scope)?
            .ok_or_else(memory_not_found)?;

        let now = self.req.now;
        let mut after = input.after.as_deref().unwrap_or_default().to_owned();
        let branches = json!(self.read_branches()?).to_string();
        let ids = input.ids.map(|ids| json!(ids).to_string());
        let scope = json!(input.scope).to_string();
        let mut checked = 0;
        let mut visible = 0;
        let mut last_visible = None;
        let mut next_cursor = None;
        let mut candidates = Vec::new();
        let mut authorized_scopes = BTreeMap::new();
        'pages: loop {
            let take = (SCAN - checked + 1).min(MAX_PAGE + 1);
            let rows = self.query(
                CANDIDATES,
                &[
                    json!(after),
                    json!(ids),
                    json!(now),
                    json!(session),
                    json!(self.project),
                    json!(scope),
                    json!(branches),
                    json!(take),
                ],
            )?;
            let end = rows.len() < take;
            for row in rows {
                checked += 1;
                if checked > SCAN {
                    return Err(Failure::new(
                        413,
                        "memory eligibility scan exceeds its bound",
                    ));
                }
                let entry: Metadata =
                    serde_json::from_value(row).map_err(|_| Failure::internal())?;
                after.clone_from(&entry.id);
                let readable = match authorized_scopes.get(&entry.scope) {
                    Some(readable) => *readable,
                    None => {
                        let source_scope =
                            serde_json::from_str(&entry.scope).map_err(|_| Failure::internal())?;
                        let readable = self.readable_memory_paths(&source_scope)?.is_some();
                        authorized_scopes.insert(entry.scope.clone(), readable);
                        readable
                    }
                };
                let lifetime: MemoryLifetime =
                    serde_json::from_str(&entry.lifetime).map_err(|_| Failure::internal())?;
                if !readable || lifetime.binding(self.db, now)? != Some(entry.binding_epoch) {
                    continue;
                }
                if visible == page {
                    next_cursor = last_visible;
                    break 'pages;
                }
                visible += 1;
                last_visible = Some(entry.id.clone());
                if let Some((score, rank, reason)) = decision(
                    entry.criticality,
                    entry.published_at,
                    entry.meaningful_at,
                    entry.new_until,
                    now,
                    input.policy,
                ) {
                    candidates.push(Candidate {
                        id: entry.id,
                        criticality: entry.criticality,
                        meaningful_revision: entry.meaningful_revision,
                        meaningful_at: entry.meaningful_at,
                        origin_session: entry.origin_session,
                        revision_session: entry.revision_session,
                        score,
                        rank,
                        reason,
                    });
                }
            }
            if end {
                break;
            }
        }
        candidates.sort_by(|a, b| {
            b.rank
                .cmp(&a.rank)
                .then_with(|| b.meaningful_at.cmp(&a.meaningful_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(json!({
            "format":"memory-delivery-eligibility-v1",
            "session":session,"evaluated_at":now,"policy":input.policy,
            "candidates":candidates,"next_cursor":next_cursor,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_is_inclusive_and_age_tracks_meaningful_change() {
        let options = Policy {
            brand_new_seconds: 0,
            ..Policy::default()
        };
        assert_eq!(
            decision(Criticality::Low, 10, 10, None, 10 + 2 * DAY as i64, options),
            Some((30, 30, Reason::ScoreThreshold))
        );
        assert_eq!(
            decision(
                Criticality::Low,
                10,
                10,
                None,
                10 + 2 * DAY as i64 + 17_280,
                options
            ),
            None
        );
        let strict = Policy {
            threshold: 50,
            ..options
        };
        assert_eq!(decision(Criticality::Low, 10, 20, None, 20, strict), None);
        assert_eq!(
            decision(Criticality::High, 10, 20, None, 20, strict),
            Some((80, 80, Reason::ScoreThreshold))
        );
    }

    #[test]
    fn new_windows_end_exclusively_and_future_dates_never_qualify() {
        let options = Policy {
            threshold: 100,
            brand_new_seconds: 5,
            ..Policy::default()
        };
        assert_eq!(
            decision(Criticality::Low, 10, 10, None, 14, options)
                .unwrap()
                .2,
            Reason::BrandNew
        );
        assert_eq!(decision(Criticality::Low, 10, 14, None, 15, options), None);
        assert_eq!(
            decision(Criticality::Low, 10, 15, Some(20), 19, options)
                .unwrap()
                .2,
            Reason::ExplicitNew
        );
        assert_eq!(
            decision(Criticality::High, 10, 19, Some(20), 20, options),
            None
        );
        assert_eq!(
            decision(Criticality::Critical, 10, 20, Some(21), 19, options),
            None
        );
        assert_eq!(
            decision(Criticality::Critical, 20, 20, None, 19, options),
            None
        );
        assert_eq!(
            decision(
                Criticality::Critical,
                10,
                10,
                None,
                10 + 60 * DAY as i64,
                options
            ),
            Some((0, 200, Reason::Critical)),
        );
    }
}

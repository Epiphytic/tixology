use super::{DAY, Settings, active, changed, configuration, roots_live};
use crate::ticket_archive::{approved, query, state};
use crate::{Failure, Operation, Reply};
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_APPROVAL: i64 = 30 * DAY;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configure {
    expected_revision: i64,
    preview_generation: i64,
    settings: Settings,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    revision: i64,
    expires_at: i64,
    acknowledge_eviction: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exact {
    revision: i64,
}

impl Operation<'_> {
    pub(crate) fn archive_compaction(&self, action: &str) -> Result<Reply, Failure> {
        let grants = self.project_administrator_grants()?;
        let row = configuration(self.db)?;
        let now = self.req.now;
        let principal = json!(self.req.principal);
        let grant_ids = json!(serde_json::to_string(&grants).map_err(|_| Failure::internal())?);
        if action == "read" {
            return Ok(Reply {
                status: 200,
                body: compaction_status(self.db, now, row.as_ref())?,
            });
        }
        let revision = row
            .as_ref()
            .and_then(|row| row["revision"].as_i64())
            .unwrap_or(0);
        self.consume_event()?;
        if action == "configure" {
            let input: Configure = self.parse()?;
            let (preview, _) = state(self.db)?.ok_or_else(changed)?;
            if input.expected_revision != revision
                || preview["generation"] != input.preview_generation
            {
                return Err(changed());
            }
            if !input.settings.valid() {
                return Err(Failure::bad_request("invalid archive compaction limits"));
            }
            if !roots_live(self.db, &principal, &grant_ids, now)? {
                return Err(Failure::forbidden());
            }
            let settings =
                serde_json::to_string(&input.settings).map_err(|_| Failure::internal())?;
            query(self.db,
                "INSERT INTO ticket_archive_compaction(singleton,revision,preview_generation,settings,configured_by,configured_grants,configured_until)
                 VALUES (1,1,?1,?2,?3,?4,?5)
                 ON CONFLICT(singleton) DO UPDATE SET revision=revision+1,preview_generation=?1,settings=?2,
                  configured_by=?3,configured_grants=?4,configured_until=?5,approved_by=NULL,approved_grants=NULL,
                  approved_at=NULL,approved_until=NULL,paused=1,cursor='',pending='[]',batch_until=0,last_report=NULL,failure_streak=0,breaker_until=0",
                &[json!(input.preview_generation),json!(settings),principal.clone(),grant_ids,json!(self.credential_expires_at)],
            )?;
        } else {
            let current = row.as_ref().ok_or_else(changed)?;
            if action == "approve" {
                let input: Approve = self.parse()?;
                let (preview, _) = state(self.db)?.ok_or_else(changed)?;
                if input.revision != revision
                    || preview["generation"] != current["preview_generation"]
                    || preview["paused"] != 0
                {
                    return Err(changed());
                }
                if !input.acknowledge_eviction {
                    return Err(Failure::bad_request(
                        "archive compaction requires explicit eviction acknowledgment",
                    ));
                }
                if current["configured_by"] == principal
                    || !roots_live(self.db, &principal, &grant_ids, now)?
                    || !roots_live(
                        self.db,
                        &current["configured_by"],
                        &current["configured_grants"],
                        now,
                    )?
                    || !approved(self.db, &preview, now)?
                {
                    return Err(Failure::forbidden());
                }
                let bound = [
                    Some(now.saturating_add(MAX_APPROVAL)),
                    preview["approved_until"].as_i64(),
                    current["configured_until"].as_i64(),
                    self.credential_expires_at,
                ]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(now);
                if input.expires_at <= now || input.expires_at > bound {
                    return Err(Failure::bad_request(
                        "archive compaction approval expiry exceeds its authority",
                    ));
                }
                query(self.db,
                    "UPDATE ticket_archive_compaction SET revision=revision+1,approved_by=?1,approved_grants=?2,approved_at=?3,
                     approved_until=?4,paused=1,pending='[]',batch_until=0 WHERE singleton=1",
                    &[principal.clone(),grant_ids,json!(now),json!(input.expires_at)],
                )?;
            } else {
                let input: Exact = self.parse()?;
                if input.revision != revision {
                    return Err(changed());
                }
                let statement = match action {
                    "resume" => {
                        if !roots_live(self.db, &principal, &grant_ids, now)? || active(self.db,current,now,false)?.is_none() { return Err(Failure::forbidden()); }
                        "UPDATE ticket_archive_compaction SET paused=0 WHERE singleton=1"
                    }
                    "pause" => "UPDATE ticket_archive_compaction SET paused=1,pending='[]',batch_until=0 WHERE singleton=1",
                    "revoke" => "UPDATE ticket_archive_compaction SET revision=revision+1,paused=1,approved_by=NULL,
                        approved_grants=NULL,approved_at=NULL,approved_until=NULL,pending='[]',batch_until=0,failure_streak=0,breaker_until=0 WHERE singleton=1",
                    _ => return Err(Failure::internal()),
                };
                query(self.db, statement, &[])?;
            }
        }
        let current = configuration(self.db)?.ok_or_else(changed)?;
        query(
            self.db,
            "INSERT INTO ticket_archive_policy_audit VALUES (?1,?2,?3,?4,?5)",
            &[
                json!(self.req.event_id),
                current["preview_generation"].clone(),
                principal,
                json!(format!("compaction:{action}")),
                json!(now),
            ],
        )?;
        Ok(Reply {
            status: 200,
            body: compaction_status(self.db, now, Some(&current))?,
        })
    }
}

fn compaction_status(db: &dyn crate::Db, now: i64, row: Option<&Value>) -> Result<Value, Failure> {
    let Some(row) = row else {
        return Ok(json!({"configured":false}));
    };
    let settings = serde_json::from_str::<Value>(row["settings"].as_str().ok_or_else(changed)?)
        .map_err(|_| Failure::internal())?;
    Ok(json!({
        "configured":true,"revision":row["revision"],"preview_generation":row["preview_generation"],
        "settings": settings,"paused":row["paused"] != 0,"approved_until":row["approved_until"],
        "authorized": active(db, row, now, true).is_ok_and(|state| state.is_some()),
        "next_run":row["next_run"],"breaker_until":row["breaker_until"],"last_report":row["last_report"].as_str().and_then(|value| serde_json::from_str::<Value>(value).ok()),
    }))
}

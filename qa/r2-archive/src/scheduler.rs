use super::*;

const MAX_INACTIVITY_MS: u64 = 365 * 24 * 60 * 60 * 1000;
const MAX_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_APPROVAL_MS: u64 = 30 * MAX_INTERVAL_MS;
const MAX_BATCH: u32 = 64;

pub(super) const SCHEMA: &str = "
    CREATE TABLE archive_policy (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        generation INTEGER NOT NULL,
        settings TEXT NOT NULL,
        approved_until INTEGER,
        paused INTEGER NOT NULL CHECK (paused IN (0, 1)),
        next_run INTEGER NOT NULL,
        cursor TEXT NOT NULL
    ) STRICT;
";

#[derive(Debug, Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub scope: String,
    pub inactivity_ms: u64,
    pub interval_ms: u64,
    pub batch_size: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            scope: String::new(),
            inactivity_ms: MIN_AGE_MS,
            interval_ms: 60_000,
            batch_size: 16,
        }
    }
}

impl Policy {
    fn validate(&self) -> Result<(), Error> {
        if self.scope.len() < 2
            || self.scope.len() > 64
            || !self.scope.ends_with('/')
            || !self
                .scope
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_/".contains(&byte))
            || !(1..=MAX_INACTIVITY_MS).contains(&self.inactivity_ms)
            || !(1_000..=MAX_INTERVAL_MS).contains(&self.interval_ms)
            || !(1..=MAX_BATCH).contains(&self.batch_size)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Schedule {
    generation: i64,
    policy: Policy,
    approved_until: Option<u64>,
    paused: bool,
    next_run: u64,
    cursor: String,
}

#[derive(Debug, Eq, PartialEq)]
pub struct BatchReport {
    pub scanned: usize,
    pub archived: usize,
    pub changed: usize,
    pub failed: usize,
    pub exclusions: BTreeMap<Reason, usize>,
    pub manifest: Option<[u8; 32]>,
}

fn schedule(db: &Connection) -> Result<Option<Schedule>, Error> {
    let record = db.query_row(
        "SELECT generation, settings, approved_until, paused, next_run, cursor FROM archive_policy",
        [],
        |row| Ok((
            row.get(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<i64>>(2)?,
            row.get(3)?,
            row.get::<_, i64>(4)?,
            row.get(5)?,
        )),
    ).optional()?;
    let Some((generation, settings, approved_until, paused, next_run, cursor)) = record else {
        return Ok(None);
    };
    let policy: Policy = serde_json::from_str(&settings).map_err(|_| Error::Integrity)?;
    policy.validate()?;
    Ok(Some(Schedule {
        generation,
        policy,
        approved_until: approved_until
            .map(u64::try_from)
            .transpose()
            .map_err(|_| Error::Integrity)?,
        paused,
        next_run: next_run.try_into().map_err(|_| Error::Integrity)?,
        cursor,
    }))
}

impl Schedule {
    fn approved(&self, now: u64) -> bool {
        self.approved_until.is_some_and(|expiry| now < expiry)
    }

    fn batch(&self, db: &Connection) -> Result<(Vec<String>, String), Error> {
        // Scope ends with ASCII '/'. The next byte bounds this prefix seek.
        let upper = format!(
            "{}0",
            self.policy
                .scope
                .strip_suffix('/')
                .ok_or(Error::Integrity)?
        );
        let mut select = db.prepare(
            "SELECT id FROM items WHERE id >= ?1 AND id < ?2 AND id > ?3 ORDER BY id LIMIT ?4",
        )?;
        let mut ids = select
            .query_map(
                params![
                    self.policy.scope,
                    upper,
                    self.cursor,
                    self.policy.batch_size + 1
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut cursor = String::new();
        if ids.len() > self.policy.batch_size as usize {
            ids.pop();
            cursor = ids.last().ok_or(Error::Integrity)?.clone();
        }
        Ok((ids, cursor))
    }
}

impl Fixture {
    pub fn configure(&self, role: Role, policy: &Policy) -> Result<i64, Error> {
        verify_role(role, Role::Operator)?;
        policy.validate()?;
        let settings = serde_json::to_string(policy).map_err(|_| Error::Invalid)?;
        Ok(self.db.query_row(
            "INSERT INTO archive_policy VALUES (1, 1, ?1, NULL, 1, 0, '')
             ON CONFLICT(singleton) DO UPDATE SET generation = generation + 1, settings = ?1,
                approved_until = NULL, paused = 1, next_run = 0, cursor = ''
             RETURNING generation",
            [settings],
            |row| row.get(0),
        )?)
    }

    pub fn approve_policy(&self, role: Role, generation: i64, expiry: u64) -> Result<(), Error> {
        verify_role(role, Role::Approver)?;
        let db = self.begin_restore()?;
        let now = Self::now(&db)?;
        if expiry <= now || expiry - now > MAX_APPROVAL_MS || expiry > i64::MAX as u64 {
            return Err(Error::Invalid);
        }
        if db.execute(
            "UPDATE archive_policy SET approved_until = ?2 WHERE generation = ?1",
            params![generation, expiry as i64],
        )? != 1
        {
            return Err(Error::Changed);
        }
        db.commit()?;
        Ok(())
    }

    pub fn set_paused(&self, role: Role, paused: bool) -> Result<(), Error> {
        verify_role(role, Role::Operator)?;
        let db = self.begin_restore()?;
        let now = Self::now(&db)?;
        let state = schedule(&db)?.ok_or(Error::Changed)?;
        if !paused && !state.approved(now) {
            return Err(Error::Forbidden);
        }
        db.execute("UPDATE archive_policy SET paused = ?1", [paused])?;
        db.commit()?;
        Ok(())
    }

    pub fn revoke_policy(&self, role: Role) -> Result<(), Error> {
        verify_role(role, Role::Approver)?;
        self.db.execute(
            "UPDATE archive_policy SET approved_until = NULL, paused = 1,
                         generation = generation + 1",
            [],
        )?;
        Ok(())
    }

    pub fn preview_policy(&self, role: Role) -> Result<Plan, Error> {
        verify_role(role, Role::Operator)?;
        let db = self.db.unchecked_transaction()?;
        let state = schedule(&db)?.ok_or(Error::Changed)?;
        let (ids, _) = state.batch(&db)?;
        self.plan_rows(
            &db,
            &ids,
            Tariff::default(),
            state.policy.inactivity_ms,
            true,
        )
    }

    // The server timer supplies the wake. The persisted clock and deadline
    // decide whether this wake can advance the batch.
    pub fn tick(&self) -> Result<Option<BatchReport>, Error> {
        let snapshot = self.db.unchecked_transaction()?;
        let now = Self::now(&snapshot)?;
        let Some(state) = schedule(&snapshot)? else {
            return Ok(None);
        };
        if state.paused || !state.approved(now) || now < state.next_run {
            return Ok(None);
        }
        let (ids, cursor) = state.batch(&snapshot)?;
        let duration = state.policy.inactivity_ms;
        let plan = self.plan_rows(&snapshot, &ids, Tariff::default(), duration, true)?;
        snapshot.commit()?;

        // R2 I/O may fail or outlive the policy. The payload and cursor are
        // still intact here. Existing objects can be reused on the next wake.
        let mut staged = Vec::new();
        let mut report = BatchReport {
            scanned: plan.scanned,
            archived: 0,
            changed: 0,
            failed: 0,
            exclusions: plan.exclusions.clone(),
            manifest: None,
        };
        for item in &plan.items {
            match self.validate_item(&self.db, item, duration) {
                Ok(Stored {
                    body: Some(body), ..
                }) => match self
                    .bucket
                    .put_exact(&item.object, &body)
                    .and_then(|()| self.verify_cold(item))
                {
                    Ok(verified) => staged.push((item, (verified.len() + OVERHEAD) as u64)),
                    Err(_) => report.failed += 1,
                },
                Ok(_) | Err(Error::Changed) => report.changed += 1,
                Err(_) => report.failed += 1,
            }
        }

        let mut db = self.begin_restore()?;
        let now = Self::now(&db)?;
        if !state.approved(now) || schedule(&db)?.as_ref() != Some(&state) {
            return Ok(None);
        }
        let mut applied = Vec::new();
        let mut encrypted_bytes = 0;
        for (item, stored_bytes) in staged {
            match self.validate_item(&db, item, duration) {
                Ok(Stored { body: Some(_), .. }) => {
                    let mut row = db.savepoint()?;
                    if Self::swap(&row, item).is_err() {
                        // FAIL can leave a partial statement applied. Undo it
                        // before permitting the batch cursor to advance.
                        row.rollback()?;
                        row.commit()?;
                        report.failed += 1;
                        continue;
                    }
                    row.commit()?;
                    encrypted_bytes += stored_bytes;
                    applied.push(item.clone());
                }
                Ok(_) | Err(Error::Changed) => report.changed += 1,
                Err(_) => report.failed += 1,
            }
        }
        report.archived = applied.len();
        if !applied.is_empty() {
            let manifest = self.make_plan(
                applied,
                report.archived,
                BTreeMap::new(),
                encrypted_bytes,
                Tariff::default(),
            )?;
            self.save_plan(&db, &manifest)?;
            report.manifest = Some(manifest.id());
        }
        let next = now
            .checked_add(state.policy.interval_ms)
            .ok_or(Error::Invalid)?;
        db.execute(
            "UPDATE archive_policy SET cursor = ?1, next_run = ?2",
            params![cursor, i64::try_from(next).map_err(|_| Error::Invalid)?],
        )?;
        db.commit()?;
        Ok(Some(report))
    }
}

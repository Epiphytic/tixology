//! Durable simulator-only admission and independent expiry reconciliation.
//!
//! A ledger retains its terminal tokens as replay tombstones. Each ledger can
//! admit at most 16,384 distinct tokens and stores at most 16 MiB of state.
//! Initial SQLite state is built privately and published without replacing
//! an existing ledger or inheriting sidecars from another database.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_provider::Fence;
use tixology_identity::managed_authority::valid_principal;

use crate::{Create, Definition, MAX_IDENTIFIER_BYTES, Placement, identifier};

mod sweep;
pub use sweep::{SimulatorApi, SweepReport};

const DAY_MS: u64 = 86_400_000;
const MAX_ROWS: usize = 16_384;
const MAX_BODY: usize = 16 * 1024 * 1024;
const MARKER: i32 = 0x5449_4342;

#[derive(Debug, thiserror::Error)]
pub enum BudgetError {
    #[error("invalid simulator budget policy or request")]
    Invalid,
    #[error("budget ledger identity or storage failed")]
    Storage,
    #[error("budget ledger busy")]
    Busy,
    #[error("budget request conflicts with an existing operation")]
    Conflict,
    #[error("simulator launch disabled")]
    Killed,
    #[error("simulator infrastructure budget exceeded")]
    Infra,
    #[error("simulator model budget exceeded")]
    Model,
    #[error("simulator concurrent capacity exceeded")]
    Capacity,
}

type Result<T> = std::result::Result<T, BudgetError>;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetPolicy {
    pub project: String,
    /// Pinned simulator provisioning principal. No live credential is accepted.
    pub owner: String,
    pub definition: Definition,
    pub daily_infra_micros: u64,
    pub daily_model_micros: u64,
    pub max_model_per_launch_micros: u64,
    pub max_concurrent: u32,
    pub max_lifetime_ms: u64,
    pub idle_ms: u64,
}

impl BudgetPolicy {
    pub fn digest(&self) -> Result<[u8; 32]> {
        if self.definition.provider != "simulator"
            || self.definition.account != "dev-simulator"
            || self.definition.resize
            || !self.definition.capabilities.contains("egress-none")
            || !identifier(&self.project)
            || !identifier(&self.owner)
            || self.daily_infra_micros == 0
            || self.daily_model_micros == 0
            || self.max_model_per_launch_micros == 0
            || self.max_model_per_launch_micros > self.daily_model_micros
            || self.max_concurrent == 0
            || self.max_concurrent > self.definition.max_concurrency
            || !(1..=crate::MAX_LIFETIME_MS).contains(&self.max_lifetime_ms)
            || self.idle_ms == 0
            || self.idle_ms > self.max_lifetime_ms
            || self.definition.digest().is_err()
        {
            return Err(BudgetError::Invalid);
        }
        Ok(Sha256::new()
            .chain_update(b"tixology/elastic/simulator-budget/v1\0")
            .chain_update(serde_json::to_vec(self).map_err(|_| BudgetError::Invalid)?)
            .finalize()
            .into())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetRequest {
    pub token: String,
    /// Authenticated simulator provisioner, separate from the guest signer.
    pub principal: String,
    pub owner: Fence,
    pub units: u32,
    pub model_micros: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CostUpdate {
    pub infra_micros: Option<u64>,
    pub model_micros: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct BudgetStatus {
    pub active: u32,
    pub cleanup_pending: u32,
    pub killed: bool,
    /// Actuals finalized today plus estimates for every unsettled charge.
    pub infra_micros: u64,
    pub model_micros: u64,
    pub unknown_infra: u32,
    pub unknown_model: u32,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    request: BudgetRequest,
    expires: u64,
    last_use: u64,
    estimate_infra: u64,
    actual: CostUpdate,
    finalized_at_ms: CostUpdate,
    sweeping: bool,
    dispatched: bool,
    instance_id: Option<String>,
    terminal: bool,
}

impl Entry {
    fn expired(&self, policy: &BudgetPolicy, now: u64) -> bool {
        now >= self.expires || now - self.last_use >= policy.idle_ms
    }

    fn create(&self, policy: &BudgetPolicy) -> Result<Create> {
        let request = &self.request;
        let definition = &policy.definition;
        Ok(Create {
            owner: request.owner.clone(),
            token: request.token.clone(),
            placement: Placement {
                account: definition.account.clone(),
                image: definition.image.clone(),
                region: definition.region.clone(),
                machine: definition
                    .machines
                    .get(&request.units)
                    .ok_or(BudgetError::Storage)?
                    .clone(),
                units: request.units,
                expires_at_ms: self.expires,
            },
        })
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    clock: u64,
    killed: bool,
    entries: BTreeMap<String, Entry>,
}

impl State {
    fn check_admission_capacity(&self, max_body: usize) -> Result<()> {
        // Size the serialized ledger with all possible post-admission growth.
        // Instance IDs use the bounded ASCII identifier format. Every entry
        // flag is monotonic and can only shrink from false to true.
        let mut largest = self.clone();
        largest.clock = u64::MAX;
        largest.killed = false;
        for entry in largest.entries.values_mut() {
            if !entry.terminal {
                entry.last_use = u64::MAX;
                if entry.instance_id.is_none() {
                    entry.instance_id = Some("i".repeat(MAX_IDENTIFIER_BYTES));
                }
            }
            for costs in [&mut entry.actual, &mut entry.finalized_at_ms] {
                costs.infra_micros.get_or_insert(u64::MAX);
                costs.model_micros.get_or_insert(u64::MAX);
            }
        }
        let body = serde_json::to_vec(&largest).map_err(|_| BudgetError::Storage)?;
        if body.len() > max_body {
            return Err(BudgetError::Capacity);
        }
        Ok(())
    }

    fn status(&self, now: u64) -> Result<BudgetStatus> {
        if now == 0 || now < self.clock {
            return Err(BudgetError::Invalid);
        }
        let mut status = BudgetStatus {
            killed: self.killed,
            ..BudgetStatus::default()
        };
        for entry in self.entries.values() {
            status.active += u32::from(!entry.terminal);
            status.cleanup_pending += u32::from(entry.sweeping && !entry.terminal);
            status.unknown_infra += u32::from(entry.actual.infra_micros.is_none());
            status.unknown_model += u32::from(entry.actual.model_micros.is_none());
            let today = Some(now / DAY_MS);
            if entry.finalized_at_ms.infra_micros.map(|at| at / DAY_MS) == today
                || entry.actual.infra_micros.is_none()
            {
                status.infra_micros = status
                    .infra_micros
                    .checked_add(entry.actual.infra_micros.unwrap_or(entry.estimate_infra))
                    .ok_or(BudgetError::Infra)?;
            }
            if entry.finalized_at_ms.model_micros.map(|at| at / DAY_MS) == today
                || entry.actual.model_micros.is_none()
            {
                status.model_micros = status
                    .model_micros
                    .checked_add(
                        entry
                            .actual
                            .model_micros
                            .unwrap_or(entry.request.model_micros),
                    )
                    .ok_or(BudgetError::Model)?;
            }
        }
        Ok(status)
    }
}

pub struct BudgetLedger {
    connection: Connection,
    path: PathBuf,
    policy: BudgetPolicy,
}

fn storage(error: rusqlite::Error) -> BudgetError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            BudgetError::Busy
        }
        _ => BudgetError::Storage,
    }
}

pub(super) fn check_path(path: &Path) -> Result<()> {
    let parent = path.parent().ok_or(BudgetError::Storage)?;
    let details = parent.metadata().map_err(|_| BudgetError::Storage)?;
    if !path.is_absolute()
        || parent.canonicalize().ok().as_deref() != Some(parent)
        || !details.is_dir()
        || details.mode() & 0o077 != 0
        || details.uid() != unsafe { libc::geteuid() }
    {
        return Err(BudgetError::Storage);
    }
    Ok(())
}

pub(super) fn check_file(details: &fs::Metadata) -> Result<()> {
    if !details.is_file()
        || details.nlink() != 1
        || details.mode() & 0o077 != 0
        || details.uid() != unsafe { libc::geteuid() }
    {
        return Err(BudgetError::Storage);
    }
    Ok(())
}

fn read(connection: &Connection, policy: &BudgetPolicy) -> Result<State> {
    let (digest, body): (Vec<u8>,Option<Vec<u8>>) = connection.query_row(
        "SELECT policy, CASE WHEN length(state)<=?1 THEN state ELSE NULL END FROM budget WHERE id=1",
        [MAX_BODY as i64], |row|Ok((row.get(0)?,row.get(1)?)),
    ).map_err(storage)?;
    if digest != policy.digest()? {
        return Err(BudgetError::Storage);
    }
    serde_json::from_slice(&body.ok_or(BudgetError::Storage)?).map_err(|_| BudgetError::Storage)
}

impl BudgetLedger {
    fn connect(path: &Path, policy: &BudgetPolicy) -> Result<Self> {
        policy.digest()?;
        check_path(path)?;
        check_file(&path.symlink_metadata().map_err(|_| BudgetError::Storage)?)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(storage)?;
        connection
            .busy_timeout(Duration::from_millis(250))
            .map_err(storage)?;
        connection
            .execute_batch(
                "PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA trusted_schema=OFF;",
            )
            .map_err(storage)?;
        Ok(Self {
            connection,
            path: path.to_owned(),
            policy: policy.clone(),
        })
    }

    pub fn create(path: &Path, policy: &BudgetPolicy) -> Result<Self> {
        let digest = policy.digest()?;
        check_path(path)?;
        let parent = path.parent().ok_or(BudgetError::Storage)?;
        let name = path.file_name().ok_or(BudgetError::Storage)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = name.to_owned();
            sidecar.push(suffix);
            match parent.join(sidecar).symlink_metadata() {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(BudgetError::Storage),
            }
        }
        let staging_dir = tempfile::Builder::new()
            .prefix(".budget-init-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .map_err(|_| BudgetError::Storage)?;
        let staging = tempfile::NamedTempFile::new_in(staging_dir.path())
            .map_err(|_| BudgetError::Storage)?;
        let mut ledger = Self::connect(staging.path(), policy)?;
        ledger
            .connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(storage)?;
        let tx = ledger
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        tx.pragma_update(None, "application_id", MARKER)
            .map_err(storage)?;
        tx.execute_batch("CREATE TABLE budget(id INTEGER PRIMARY KEY CHECK(id=1),policy BLOB NOT NULL,state BLOB NOT NULL) STRICT;").map_err(storage)?;
        tx.execute(
            "INSERT INTO budget VALUES (1,?1,?2)",
            params![
                digest.as_slice(),
                serde_json::to_vec(&State::default()).map_err(|_| BudgetError::Storage)?
            ],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        let checkpoint_busy: i32 = ledger
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .map_err(storage)?;
        if checkpoint_busy != 0 {
            return Err(BudgetError::Busy);
        }
        ledger
            .connection
            .close()
            .map_err(|(_, error)| storage(error))?;
        staging
            .as_file()
            .sync_all()
            .map_err(|_| BudgetError::Storage)?;
        staging
            .persist_noclobber(path)
            .map_err(|_| BudgetError::Storage)?;
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| BudgetError::Storage)?;
        Self::open(path, policy)
    }

    pub fn open(path: &Path, policy: &BudgetPolicy) -> Result<Self> {
        let ledger = Self::connect(path, policy)?;
        let marker: i32 = ledger
            .connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(storage)?;
        let mode: String = ledger
            .connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(storage)?;
        if marker != MARKER || mode != "wal" {
            return Err(BudgetError::Storage);
        }
        read(&ledger.connection, policy)?;
        Ok(ledger)
    }

    fn mutate<T>(
        &mut self,
        now: u64,
        action: impl FnOnce(&mut State, &BudgetPolicy) -> Result<T>,
    ) -> Result<T> {
        self.mutate_at(now, |state, policy, observed| {
            if now != observed {
                return Err(BudgetError::Invalid);
            }
            action(state, policy)
        })
    }

    // Exact effect receipts can arrive after a different controller advances
    // the clock. Apply them with the current ledger clock, without rewinding it.
    fn mutate_at<T>(
        &mut self,
        now: u64,
        action: impl FnOnce(&mut State, &BudgetPolicy, u64) -> Result<T>,
    ) -> Result<T> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let mut state = read(&tx, &self.policy)?;
        if now == 0 {
            return Err(BudgetError::Invalid);
        }
        let observed = now.max(state.clock);
        let result = action(&mut state, &self.policy, observed)?;
        state.clock = observed;
        let body = serde_json::to_vec(&state).map_err(|_| BudgetError::Storage)?;
        if body.len() > MAX_BODY {
            return Err(BudgetError::Capacity);
        }
        tx.execute("UPDATE budget SET state=?1 WHERE id=1", [body])
            .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }

    pub fn status(&self, now: u64) -> Result<BudgetStatus> {
        read(&self.connection, &self.policy)?.status(now)
    }

    /// Reserve capacity and both spend estimates before any create effect.
    /// The returned command has reviewed placement and exact immutable tags.
    pub fn reserve(&mut self, request: &BudgetRequest, now: u64) -> Result<Create> {
        self.mutate(now, |state, policy| {
            if state.killed {
                return Err(BudgetError::Killed);
            }
            let definition = &policy.definition;
            if !identifier(&request.token)
                || request.owner.project != policy.project
                || request.owner.provider != definition.provider
                || request.principal != policy.owner
                || !valid_principal(&request.owner.host_key)
                || request.owner.definition
                    != definition.digest().map_err(|_| BudgetError::Invalid)?
                || !identifier(&request.owner.shortage)
                || request.owner.generation == 0
                || request.owner.token == [0; 32]
                || !definition.machines.contains_key(&request.units)
                || request.model_micros > policy.max_model_per_launch_micros
                || now >= definition.provision_until_ms
            {
                return Err(BudgetError::Invalid);
            }
            let infra = definition
                .unit_cost
                .checked_mul(request.units.into())
                .ok_or(BudgetError::Invalid)?;
            if infra > definition.max_instance_cost {
                return Err(BudgetError::Infra);
            }
            if let Some(entry) = state.entries.get(&request.token) {
                return if !entry.terminal
                    && !entry.sweeping
                    && !entry.expired(policy, now)
                    && entry.request == *request
                {
                    entry.create(policy)
                } else {
                    Err(BudgetError::Conflict)
                };
            }
            if state
                .entries
                .values()
                .any(|entry| entry.request.owner == request.owner)
            {
                return Err(BudgetError::Conflict);
            }
            let current = state.status(now)?;
            if current.active >= policy.max_concurrent || state.entries.len() >= MAX_ROWS {
                return Err(BudgetError::Capacity);
            }
            let active_infra = state
                .entries
                .values()
                .filter(|entry| !entry.terminal)
                .try_fold(infra, |used, entry| used.checked_add(entry.estimate_infra))
                .ok_or(BudgetError::Capacity)?;
            if active_infra > definition.max_total_cost {
                return Err(BudgetError::Capacity);
            }
            if current
                .infra_micros
                .checked_add(infra)
                .is_none_or(|next| next > policy.daily_infra_micros)
            {
                return Err(BudgetError::Infra);
            }
            if current
                .model_micros
                .checked_add(request.model_micros)
                .is_none_or(|next| next > policy.daily_model_micros)
            {
                return Err(BudgetError::Model);
            }
            let expires = now
                .checked_add(policy.max_lifetime_ms)
                .ok_or(BudgetError::Invalid)?
                .min(definition.instance_expiry_ms);
            let entry = Entry {
                request: request.clone(),
                expires,
                last_use: now,
                estimate_infra: infra,
                actual: CostUpdate::default(),
                finalized_at_ms: CostUpdate::default(),
                sweeping: false,
                dispatched: false,
                instance_id: None,
                terminal: false,
            };
            let create = entry.create(policy)?;
            state.entries.insert(request.token.clone(), entry);
            state.check_admission_capacity(MAX_BODY)?;
            Ok(create)
        })
    }

    pub(super) fn authorize_simulator_create(&mut self, create: &Create, now: u64) -> Result<()> {
        self.mutate_at(now, |state, policy, observed| {
            let status = state.status(observed)?;
            if state.killed
                || status.infra_micros > policy.daily_infra_micros
                || status.model_micros > policy.daily_model_micros
            {
                return Err(BudgetError::Killed);
            }
            let entry = state
                .entries
                .get_mut(&create.token)
                .ok_or(BudgetError::Conflict)?;
            if entry.terminal
                || entry.sweeping
                || entry.expired(policy, observed)
                || observed >= policy.definition.provision_until_ms
                || entry.create(policy)? != *create
            {
                return Err(BudgetError::Conflict);
            }
            entry.dispatched = true;
            Ok(())
        })
    }

    pub(super) fn simulator_cleanup_operation(create: &Create, id: &str) -> String {
        sweep::deletion(create, id).operation
    }

    pub(super) fn authorizes_simulator_cleanup(
        &self,
        create: &Create,
        id: &str,
        operation: &str,
    ) -> Result<bool> {
        let state = read(&self.connection, &self.policy)?;
        let Some(entry) = state.entries.get(&create.token) else {
            return Ok(false);
        };
        Ok(entry.sweeping
            && !entry.terminal
            && entry.create(&self.policy)? == *create
            && entry.instance_id.as_deref() == Some(id)
            && Self::simulator_cleanup_operation(create, id) == operation)
    }

    /// Each terminal accounting dimension is immutable and may be reconciled
    /// separately. An actual charge above its hold remains chargeable.
    pub fn record_costs(&mut self, token: &str, update: CostUpdate, now: u64) -> Result<()> {
        self.mutate(now, |state, _| {
            let entry = state.entries.get_mut(token).ok_or(BudgetError::Conflict)?;
            if !entry.terminal {
                return Err(BudgetError::Conflict);
            }
            for (actual, finalized_at, new) in [
                (
                    &mut entry.actual.infra_micros,
                    &mut entry.finalized_at_ms.infra_micros,
                    update.infra_micros,
                ),
                (
                    &mut entry.actual.model_micros,
                    &mut entry.finalized_at_ms.model_micros,
                    update.model_micros,
                ),
            ] {
                let Some(new) = new else { continue };
                match *actual {
                    Some(old) if old != new => return Err(BudgetError::Conflict),
                    Some(_) => {}
                    None => {
                        *actual = Some(new);
                        *finalized_at = Some(now);
                    }
                }
            }
            Ok(())
        })
    }

    /// Request settlement of this exact retired simulator reservation.
    /// An undispatched hold is permanently closed against future dispatch.
    pub fn retire(&mut self, create: &Create, now: u64) -> Result<()> {
        self.mutate(now, |state, policy| {
            let entry = state
                .entries
                .get_mut(&create.token)
                .ok_or(BudgetError::Conflict)?;
            if entry.create(policy)? != *create {
                return Err(BudgetError::Conflict);
            }
            entry.sweeping = true;
            if !entry.dispatched {
                entry.terminal = true;
            }
            Ok(())
        })
    }

    /// Recover a simulator reservation when the caller lost the create receipt.
    /// The exact owner must have no unsettled dispatch. Closing the hold and
    /// checking the dispatch flag share the same transaction as create admission.
    pub fn retire_undispatched_owner(&mut self, owner: &Fence, now: u64) -> Result<()> {
        self.mutate(now, |state, _| {
            for entry in state
                .entries
                .values_mut()
                .filter(|entry| !entry.terminal && entry.request.owner == *owner)
            {
                if entry.dispatched {
                    return Err(BudgetError::Conflict);
                }
                entry.sweeping = true;
                entry.terminal = true;
                entry.actual = CostUpdate {
                    infra_micros: Some(0),
                    model_micros: Some(0),
                };
                entry.finalized_at_ms = CostUpdate {
                    infra_micros: Some(now),
                    model_micros: Some(now),
                };
            }
            Ok(())
        })
    }

    pub fn touch(&mut self, token: &str, now: u64) -> Result<()> {
        self.mutate(now, |state, policy| {
            let entry = state.entries.get_mut(token).ok_or(BudgetError::Conflict)?;
            if state.killed || entry.sweeping || entry.terminal || entry.expired(policy, now) {
                return Err(BudgetError::Conflict);
            }
            entry.last_use = now;
            Ok(())
        })
    }

    pub fn set_kill_switch(&mut self, enabled: bool, now: u64) -> Result<()> {
        self.mutate_at(now, |state, _, observed| {
            if !enabled && now != observed {
                return Err(BudgetError::Invalid);
            }
            state.killed = enabled;
            Ok(())
        })
    }

    fn sweep_guard(&self) -> Result<File> {
        let mut name = self
            .path
            .file_name()
            .ok_or(BudgetError::Storage)?
            .to_owned();
        name.push(".sweep.lock");
        let path = self.path.with_file_name(name);
        let file = OpenOptions::new()
            .write(true)
            .read(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| BudgetError::Storage)?;
        check_file(&file.metadata().map_err(|_| BudgetError::Storage)?)?;
        file.try_lock().map_err(|_| BudgetError::Busy)?;
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_leaves_room_for_largest_settlement_and_clock() {
        let token = "t".repeat(128);
        let mut state = State::default();
        state.entries.insert(
            token.clone(),
            Entry {
                request: BudgetRequest {
                    token: token.clone(),
                    principal: "p".repeat(128),
                    owner: Fence {
                        project: "p".repeat(128),
                        provider: "simulator".into(),
                        generation: u64::MAX,
                        shortage: "s".repeat(128),
                        definition: [255; 32],
                        token: [255; 32],
                        host_key: "h".repeat(130),
                    },
                    units: u32::MAX,
                    model_micros: u64::MAX,
                },
                expires: u64::MAX,
                last_use: 0,
                estimate_infra: u64::MAX,
                actual: CostUpdate::default(),
                finalized_at_ms: CostUpdate::default(),
                sweeping: false,
                dispatched: false,
                instance_id: None,
                terminal: false,
            },
        );
        let admitted_bytes = serde_json::to_vec(&state).unwrap().len();
        assert!(matches!(
            state.check_admission_capacity(admitted_bytes),
            Err(BudgetError::Capacity)
        ));

        let max_cost = CostUpdate {
            infra_micros: Some(u64::MAX),
            model_micros: Some(u64::MAX),
        };
        let mut settled = state.clone();
        settled.clock = u64::MAX;
        let entry = settled.entries.get_mut(&token).unwrap();
        entry.last_use = u64::MAX;
        entry.actual = max_cost;
        entry.finalized_at_ms = max_cost;
        entry.instance_id = Some("i".repeat(MAX_IDENTIFIER_BYTES));
        entry.dispatched = true;
        entry.sweeping = true;
        entry.terminal = true;
        let settled_bytes = serde_json::to_vec(&settled).unwrap().len();
        // Three false -> true transitions shorten the settled representation.
        let capacity = settled_bytes + 3;
        state.check_admission_capacity(capacity).unwrap();
        settled.check_admission_capacity(capacity).unwrap();
        assert!(matches!(
            state.check_admission_capacity(capacity - 1),
            Err(BudgetError::Capacity)
        ));
    }
}

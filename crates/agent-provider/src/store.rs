use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions, TryLockError},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::{
    model::{digest, id},
    *,
};

const MARKER: i32 = 0x54495052;
const MAX_ROWS: usize = 1_024;
const MAX_NONCES: usize = 16_384;
const MAX_BODY: usize = 8 * 1024 * 1024;
const MAX_WINDOW: u64 = 300_000;

#[derive(Default, Deserialize, Serialize)]
pub(crate) struct Data {
    pub rows: BTreeMap<String, Allocation>,
    pub incarnation: [u8; 32],
    revoked: BTreeSet<[u8; 32]>,
    blocked: bool,
    nonces: BTreeMap<String, u64>,
    clock: u64,
}

pub struct Ledger {
    connection: Connection,
    path: PathBuf,
    pub(crate) policy: Policy,
}

impl Ledger {
    pub fn create(path: &Path, policy: &Policy) -> Result<Self> {
        validate_policy(policy)?;
        secure_path(path, true)?;
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|_| Error::Storage)?,
        );
        let mut data = Data::default();
        getrandom::fill(&mut data.incarnation).map_err(|_| Error::Storage)?;
        let mut ledger = Self::connect(path, policy)?;
        ledger
            .connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(sql)?;
        let tx = ledger
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        tx.pragma_update(None, "application_id", MARKER)
            .map_err(sql)?;
        tx.execute_batch("CREATE TABLE ledger (id INTEGER PRIMARY KEY CHECK(id=1), policy BLOB NOT NULL, body BLOB NOT NULL) STRICT;").map_err(sql)?;
        tx.execute(
            "INSERT INTO ledger VALUES (1, ?1, ?2)",
            rusqlite::params![policy_hash(policy)?.as_slice(), encode(&data)?],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(ledger)
    }

    pub fn open(path: &Path, policy: &Policy) -> Result<Self> {
        validate_policy(policy)?;
        secure_path(path, false)?;
        let ledger = Self::connect(path, policy)?;
        let marker: i32 = ledger
            .connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(sql)?;
        let mode: String = ledger
            .connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(sql)?;
        if marker != MARKER || mode != "wal" {
            return Err(Error::Storage);
        }
        let _ = ledger.read()?;
        Ok(ledger)
    }

    fn connect(path: &Path, policy: &Policy) -> Result<Self> {
        check_file(path)?;
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(sql)?;
        connection
            .busy_timeout(Duration::from_millis(250))
            .map_err(sql)?;
        connection
            .execute_batch(
                "PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA trusted_schema=OFF;",
            )
            .map_err(sql)?;
        Ok(Self {
            connection,
            path: path.to_owned(),
            policy: policy.clone(),
        })
    }

    pub fn discover(&self) -> &BTreeMap<String, Provider> {
        &self.policy.providers
    }

    pub fn allocation(&self, shortage: &str) -> Result<Option<Allocation>> {
        Ok(self.read()?.rows.remove(shortage))
    }

    /// Opaque identity of this initialized provider ledger.
    pub fn incarnation(&self) -> Result<[u8; 32]> {
        Ok(self.read()?.incarnation)
    }

    /// Read the exact signed operation already committed before adapter dispatch.
    pub fn pending_effect(&self, fence: &Fence) -> Result<Option<(String, Effect)>> {
        let data = self.read()?;
        if data.blocked {
            return Err(Error::Authority);
        }
        Ok(data
            .rows
            .get(&fence.shortage)
            .filter(|row| row.fence == *fence && row.reused_host.is_none())
            .and_then(|row| row.pending.clone()))
    }

    /// Check enrolled and verified use against the exact native resource and fence.
    pub fn authorizes_enrolled_use(
        &self,
        fence: &Fence,
        resource_id: &str,
        now: u64,
    ) -> Result<bool> {
        let data = self.read()?;
        if data.blocked || now == 0 || now < data.clock {
            return Err(Error::Authority);
        }
        Ok(data.rows.get(&fence.shortage).is_some_and(|row| {
            row.fence == *fence
                && row.phase == Phase::InUse
                && !row.cancelled
                && row.reused_host.is_none()
                && row.enrollment_expires.is_some_and(|until| now < until)
                && row
                    .resource
                    .as_ref()
                    .is_some_and(|resource| resource.id == resource_id)
        }))
    }

    /// Check a managed borrower against its separately enrolled exact owner.
    /// A drain remains possible after expiry or cancellation.
    pub fn authorizes_warm(
        &self,
        host: &Fence,
        resource_id: &str,
        borrower: &Fence,
        now: u64,
        drain: bool,
    ) -> Result<bool> {
        let data = self.read()?;
        if data.blocked || now == 0 || now < data.clock {
            return Err(Error::Authority);
        }
        let Some(owner) = data.rows.get(&host.shortage) else {
            return Ok(false);
        };
        let Some(lease) = data.rows.get(&borrower.shortage) else {
            return Ok(false);
        };
        Ok(owner.fence == *host
            && lease.fence == *borrower
            && owner.phase == Phase::Ready
            && owner.reused_host.is_none()
            && owner
                .resource
                .as_ref()
                .is_some_and(|item| item.id == resource_id)
            && lease.reused_host.as_deref() == Some(&format!("managed:{}", host.shortage))
            && if drain {
                lease.phase == Phase::Draining
            } else {
                lease.phase == Phase::InUse
                    && !owner.cancelled
                    && !lease.cancelled
                    && owner.enrollment_expires.is_some_and(|until| now < until)
            })
    }

    pub fn plan(&self, demand: &Demand, now: u64) -> Result<Vec<String>> {
        validate_demand(demand)?;
        let data = self.read()?;
        if data.blocked || now == 0 || now < data.clock {
            return Err(Error::Authority);
        }
        if data.nonces.len() >= MAX_NONCES
            && data
                .nonces
                .values()
                .filter(|expires| **expires > now)
                .count()
                >= MAX_NONCES
        {
            return Err(Error::Capacity);
        }
        if !data.rows.contains_key(&demand.shortage) {
            row_room(&data)?;
        }
        Ok(crate::operations::eligible(
            &self.policy,
            &data,
            demand,
            now,
        ))
    }

    pub(crate) fn read_at(&self, now: u64) -> Result<Data> {
        let data = self.read()?;
        if data.blocked || now == 0 || now < data.clock {
            return Err(Error::Authority);
        }
        Ok(data)
    }

    fn read(&self) -> Result<Data> {
        load(&self.connection, &self.policy)
    }

    pub(crate) fn mutate<T>(
        &mut self,
        action: impl FnOnce(&Policy, &mut Data) -> Result<T>,
    ) -> Result<T> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        let mut data = load(&tx, &self.policy)?;
        let output = action(&self.policy, &mut data)?;
        tx.execute("UPDATE ledger SET body=?1 WHERE id=1", [encode(&data)?])
            .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(output)
    }

    pub(crate) fn read_environments(&self) -> Result<crate::environment::Registry> {
        load(&self.connection, &self.policy)?;
        environments(&self.connection)
    }

    pub(crate) fn lock_environment_slot(&self, domain: u16, slot: u16) -> Result<File> {
        let mut name = self.path.file_name().ok_or(Error::Storage)?.to_owned();
        name.push(format!(".environment-{domain}-{slot}.lock"));
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path.with_file_name(name))
            .map_err(|_| Error::Storage)?;
        check_file_metadata(&guard.metadata().map_err(|_| Error::Storage)?)?;
        guard.try_lock().map_err(|err| match err {
            TryLockError::WouldBlock => Error::Busy,
            TryLockError::Error(_) => Error::Storage,
        })?;
        Ok(guard)
    }

    pub(crate) fn mutate_environments<T>(
        &mut self,
        action: impl FnOnce(
            &Policy,
            &mut crate::environment::Registry,
            &rusqlite::Transaction<'_>,
        ) -> Result<T>,
    ) -> Result<T> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sql)?;
        load(&tx, &self.policy)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS environments (
                id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL
             ) STRICT;
             CREATE TABLE IF NOT EXISTS retired_environments (
                id TEXT PRIMARY KEY, generation BLOB NOT NULL
             ) STRICT, WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS released_environment_assignments (
                assignment TEXT NOT NULL, generation BLOB NOT NULL,
                PRIMARY KEY (assignment, generation)
             ) STRICT, WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS settled_environment_cleanup (
                evidence BLOB PRIMARY KEY
             ) STRICT, WITHOUT ROWID;",
        )
        .map_err(sql)?;
        let mut registry = environments(&tx)?;
        registry.archive(&tx)?;
        let output = action(&self.policy, &mut registry, &tx)?;
        registry.archive(&tx)?;
        let body = encode_environments(&registry)?;
        if body.len() > MAX_BODY {
            return Err(Error::Capacity);
        }
        tx.execute(
            "INSERT INTO environments VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET body=excluded.body",
            [body],
        )
        .map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(output)
    }

    /// Called only by the trusted supervisor from authoritative revocation data.
    pub fn revoke(&mut self, grant_digest: [u8; 32]) -> Result<()> {
        self.mutate(|_, data| {
            if !data.revoked.contains(&grant_digest) && data.revoked.len() == MAX_NONCES {
                data.blocked = true;
            } else {
                data.revoked.insert(grant_digest);
            }
            Ok(())
        })
    }
}

pub(crate) fn authorize(
    policy: &Policy,
    data: &mut Data,
    auth: &Authorization,
    now: u64,
) -> Result<()> {
    let intent = &auth.intent;
    let grant = &auth.grant.grant;
    if data.blocked
        || !id(&intent.provider)
        || !id(&intent.shortage)
        || !id(&intent.nonce)
        || !policy.providers.contains_key(&intent.provider)
        || now == 0
        || now < data.clock
        || intent.issued_at > now
        || now >= intent.expires_at
        || intent.expires_at.saturating_sub(intent.issued_at) > MAX_WINDOW
        || grant.issuer != policy.operator
        || grant.parent.is_some()
        || (grant.scope != provider_scope(&policy.project, &intent.provider, policy.generation)
            && grant.scope != intent.scope(&policy.project, policy.generation))
        || grant.issued_at > intent.issued_at
        || grant.expires_at < intent.expires_at
        || !grant.permissions.contains(&Permission::Provision)
    {
        return Err(Error::Authority);
    }
    let grant_digest = auth.grant.verify().map_err(|_| Error::Authority)?;
    if data.revoked.contains(&grant_digest) || auth.signed.request != intent.request(&auth.grant)? {
        return Err(Error::Authority);
    }
    auth.signed.verify().map_err(|_| Error::Authority)?;
    let nonce = digest(
        b"tixology/agent-provider/nonce/v1\0",
        &(&grant.recipient, &intent.nonce),
    )?;
    data.nonces.retain(|_, expires_at| *expires_at > now);
    let nonce = hex::encode(nonce);
    if data.nonces.contains_key(&nonce) {
        return Err(Error::Replay);
    }
    if data.nonces.len() == MAX_NONCES {
        return Err(Error::Capacity);
    }
    data.nonces.insert(nonce, intent.expires_at);
    data.clock = now;
    Ok(())
}

pub(crate) fn validate_demand(demand: &Demand) -> Result<()> {
    if !id(&demand.shortage)
        || !capabilities(&demand.capabilities)
        || demand.units == 0
        || !tixology_identity::managed_authority::valid_principal(&demand.host_key)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn capabilities(caps: &BTreeSet<String>) -> bool {
    caps.len() <= 32 && caps.iter().all(|cap| id(cap))
}

fn validate_policy(policy: &Policy) -> Result<()> {
    if !id(&policy.project)
        || policy.generation == 0
        || policy.providers.is_empty()
        || policy.providers.len() > 32
        || policy.statics.len() > MAX_ROWS
        || !tixology_identity::managed_authority::valid_principal(&policy.operator)
        || !policy.providers.iter().all(|(name, spec)| {
            id(name)
                && spec.definition != [0; 32]
                && capabilities(&spec.capabilities)
                && match spec.kind {
                    Kind::Static => spec.features.is_empty() && spec.unit_cost == 0,
                    Kind::Managed => {
                        spec.max_concurrency > 0
                            && spec.max_concurrency as usize <= MAX_ROWS
                            && spec.unit_cost > 0
                            && spec.max_cost >= spec.unit_cost
                    }
                }
        })
    {
        return Err(Error::Invalid);
    }
    let mut ids = BTreeSet::new();
    if !policy.statics.iter().all(|host| {
        id(&host.host)
            && host.units > 0
            && ids.insert(&host.host)
            && policy.providers.get(&host.provider).is_some_and(|spec| {
                spec.kind == Kind::Static && host.capabilities.is_subset(&spec.capabilities)
            })
    }) {
        return Err(Error::Invalid);
    }
    Ok(())
}

pub(crate) fn row_room(data: &Data) -> Result<()> {
    if data.rows.len() >= MAX_ROWS {
        return Err(Error::Capacity);
    }
    Ok(())
}

fn secure_path(path: &Path, creating: bool) -> Result<()> {
    let parent = path.parent().ok_or(Error::Invalid)?;
    let info = fs::symlink_metadata(parent).map_err(|_| Error::Storage)?;
    let uid = unsafe { libc::geteuid() };
    if !path.is_absolute()
        || parent.canonicalize().ok().as_deref() != Some(parent)
        || !info.is_dir()
        || info.uid() != uid
        || info.mode() & 0o7777 != 0o700
    {
        return Err(Error::Storage);
    }
    for ancestor in parent.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor).map_err(|_| Error::Storage)?;
        let sticky_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if !metadata.is_dir()
            || ![0, uid].contains(&metadata.uid())
            || (metadata.mode() & 0o022 != 0 && !sticky_root)
        {
            return Err(Error::Storage);
        }
    }
    let base = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Error::Invalid)?;
    if !id(base) {
        return Err(Error::Invalid);
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = path.with_file_name(format!("{base}{suffix}"));
        match fs::symlink_metadata(&sidecar) {
            Ok(_) if creating => return Err(Error::Storage),
            Ok(_) => check_file(&sidecar)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Storage),
        }
    }
    Ok(())
}

fn check_file(path: &Path) -> Result<()> {
    check_file_metadata(&fs::symlink_metadata(path).map_err(|_| Error::Storage)?)
}

fn check_file_metadata(info: &fs::Metadata) -> Result<()> {
    if !info.is_file()
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & 0o7777 != 0o600
        || info.nlink() != 1
    {
        return Err(Error::Storage);
    }
    Ok(())
}

fn load(connection: &Connection, policy: &Policy) -> Result<Data> {
    let (actual, body): (Vec<u8>, Vec<u8>) = connection
        .query_row(
            "SELECT policy, body FROM ledger WHERE id=1 AND length(policy)=32 AND length(body)<=?1",
            [MAX_BODY as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(sql)?;
    if actual != policy_hash(policy)? {
        return Err(Error::Authority);
    }
    serde_json::from_slice(&body).map_err(|_| Error::Storage)
}

const PLACEMENT_REGISTRY_VERSION: u8 = 1;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VersionedRegistry<T> {
    registry_version: u8,
    registry: T,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RegistryWire {
    Versioned(VersionedRegistry<crate::environment::Registry>),
    Legacy(crate::environment::Registry),
}

fn encode_environments(registry: &crate::environment::Registry) -> Result<Vec<u8>> {
    // Older readers require the top-level environment and receipt fields.
    // Removing them when placement is enabled fences their write path.
    if registry.placement_configured() {
        serde_json::to_vec(&VersionedRegistry {
            registry_version: PLACEMENT_REGISTRY_VERSION,
            registry,
        })
    } else {
        serde_json::to_vec(registry)
    }
    .map_err(|_| Error::Storage)
}

fn decode_environments(body: &[u8]) -> Result<crate::environment::Registry> {
    match serde_json::from_slice(body).map_err(|_| Error::Storage)? {
        RegistryWire::Versioned(VersionedRegistry {
            registry_version: PLACEMENT_REGISTRY_VERSION,
            registry,
        }) if registry.placement_configured() => Ok(registry),
        RegistryWire::Legacy(registry) if !registry.placement_configured() => Ok(registry),
        _ => Err(Error::Storage),
    }
}

fn environments(connection: &Connection) -> Result<crate::environment::Registry> {
    use rusqlite::OptionalExtension;
    let present: bool = connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE name='environments' AND type='table')",
        [], |row| row.get(0),
    ).map_err(sql)?;
    if !present {
        return Ok(crate::environment::Registry::default());
    }
    let body: Option<Vec<u8>> = connection.query_row(
        "SELECT CASE WHEN length(body)<=?1 THEN body ELSE NULL END FROM environments WHERE id=1",
        [MAX_BODY as i64], |row| row.get::<_, Option<Vec<u8>>>(0),
    ).optional().map_err(sql)?
        .map(|body| body.ok_or(Error::Storage)).transpose()?;
    body.map_or_else(
        || Ok(crate::environment::Registry::default()),
        |body| decode_environments(&body),
    )
}

fn encode(data: &Data) -> Result<Vec<u8>> {
    let value = serde_json::to_vec(data).map_err(|_| Error::Storage)?;
    if value.len() > MAX_BODY {
        return Err(Error::Capacity);
    }
    Ok(value)
}

fn policy_hash(policy: &Policy) -> Result<[u8; 32]> {
    digest(b"tixology/agent-provider/policy/v1\0", policy)
}

pub(crate) fn sql(error: rusqlite::Error) -> Error {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            Error::Busy
        }
        _ => Error::Storage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tixology_identity::{
        managed_authority::{sign_grant, sign_request},
        public_key,
    };

    #[test]
    fn nonce_capacity_recovers_after_expiry_without_accepting_rollback_clock() {
        let operator = format!("{:064x}", 1);
        let controller = format!("{:064x}", 2);
        let policy = Policy {
            project: "test".into(),
            operator: public_key(&operator).unwrap(),
            generation: 1,
            providers: [(
                "fleet".into(),
                Provider {
                    kind: Kind::Static,
                    definition: [1; 32],
                    features: [].into(),
                    capabilities: [].into(),
                    max_concurrency: 0,
                    max_cost: 0,
                    unit_cost: 0,
                },
            )]
            .into(),
            statics: vec![],
        };
        let grant = sign_grant(
            &operator,
            Grant {
                issuer: policy.operator.clone(),
                recipient: public_key(&controller).unwrap(),
                scope: provider_scope(&policy.project, "fleet", 1),
                permissions: [Permission::Provision].into(),
                issued_at: 1,
                expires_at: 100,
                parent: None,
            },
        )
        .unwrap();
        let make = |nonce: &str, expires_at| {
            let intent = Intent {
                provider: "fleet".into(),
                shortage: "held".into(),
                nonce: nonce.into(),
                issued_at: 1,
                expires_at,
                action: Action::Reconcile,
            };
            Authorization {
                signed: sign_request(&controller, intent.request(&grant).unwrap()).unwrap(),
                intent,
                grant: grant.clone(),
            }
        };
        let mut data = Data {
            nonces: (0..MAX_NONCES - 1)
                .map(|index| (format!("{index:064x}"), 10))
                .collect(),
            ..Data::default()
        };
        let old = make("old", 10);
        authorize(&policy, &mut data, &old, 5).unwrap();
        assert!(matches!(
            authorize(&policy, &mut data, &old, 5),
            Err(Error::Replay)
        ));
        let new = make("new", 20);
        assert!(matches!(
            authorize(&policy, &mut data, &new, 5),
            Err(Error::Capacity)
        ));
        authorize(&policy, &mut data, &new, 10).unwrap();
        assert_eq!(data.nonces.len(), 1);
        assert!(matches!(
            authorize(&policy, &mut data, &old, 9),
            Err(Error::Authority)
        ));
        assert!(matches!(
            authorize(&policy, &mut data, &old, 10),
            Err(Error::Authority)
        ));
    }

    #[test]
    fn planning_refuses_blocked_or_full_ledgers() {
        use std::os::unix::fs::PermissionsExt;

        let operator = format!("{:064x}", 1);
        let controller = format!("{:064x}", 2);
        let policy = Policy {
            project: "test".into(),
            operator: public_key(&operator).unwrap(),
            generation: 1,
            providers: [(
                "cloud".into(),
                Provider {
                    kind: Kind::Managed,
                    definition: [1; 32],
                    features: [Feature::Create].into(),
                    capabilities: [].into(),
                    max_concurrency: 2,
                    max_cost: 2,
                    unit_cost: 1,
                },
            )]
            .into(),
            statics: vec![],
        };
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(Path::new("/tmp").canonicalize().unwrap())
            .unwrap();
        let mut ledger =
            Ledger::create(&directory.path().join("provider.sqlite"), &policy).unwrap();
        let demand = Demand {
            shortage: "fresh".into(),
            capabilities: [].into(),
            units: 1,
            host_key: public_key(&controller).unwrap(),
        };
        let grant = sign_grant(
            &operator,
            Grant {
                issuer: policy.operator.clone(),
                recipient: public_key(&controller).unwrap(),
                scope: provider_scope(&policy.project, "cloud", 1),
                permissions: [Permission::Provision].into(),
                issued_at: 1,
                expires_at: 100,
                parent: None,
            },
        )
        .unwrap();
        let intent = Intent {
            provider: "cloud".into(),
            shortage: "fresh".into(),
            nonce: "reserve".into(),
            issued_at: 1,
            expires_at: 100,
            action: Action::Reserve(demand.clone()),
        };
        let command = Authorization {
            signed: sign_request(&controller, intent.request(&grant).unwrap()).unwrap(),
            intent,
            grant,
        };
        ledger
            .mutate(|_, data| {
                data.nonces = (0..MAX_NONCES).map(|i| (format!("{i:064x}"), 10)).collect();
                Ok(())
            })
            .unwrap();
        assert!(matches!(ledger.plan(&demand, 9), Err(Error::Capacity)));
        assert!(matches!(ledger.reserve(&command, 9), Err(Error::Capacity)));
        assert_eq!(ledger.plan(&demand, 10).unwrap(), ["cloud"]);
        let row = ledger.reserve(&command, 10).unwrap();
        ledger
            .mutate(|_, data| {
                data.rows
                    .extend((0..MAX_ROWS - 1).map(|i| (format!("held-{i}"), row.clone())));
                Ok(())
            })
            .unwrap();
        let next = Demand {
            shortage: "next".into(),
            ..demand.clone()
        };
        assert!(matches!(ledger.plan(&next, 10), Err(Error::Capacity)));
        assert_eq!(ledger.plan(&demand, 10).unwrap(), ["cloud"]);
        ledger
            .mutate(|_, data| {
                data.blocked = true;
                Ok(())
            })
            .unwrap();
        assert!(matches!(ledger.plan(&demand, 10), Err(Error::Authority)));
    }
}

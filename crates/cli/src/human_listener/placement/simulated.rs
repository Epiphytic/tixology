use super::{super::*, Mode};
use tixology_agent_cloud::{
    Cloud, CloudApi, Create, Definition, Evidence, Identity, Lookup, LookupKey, LookupMode,
    budget::{BudgetLedger, BudgetPolicy, BudgetRequest},
    simulator::{Config as SimulatorConfig, Simulator},
};
use tixology_agent_provider::{
    Action, Allocation, Authorization, Demand, Enrollment, Fence, Intent, Ledger, Phase, Policy,
};
use tixology_identity::managed_authority::{Grant, Permission, sign_grant, sign_request};

const SLOT_IDLE: u64 = 120_000;
const PROFILE_LIFETIME: u64 = 65 * 60 * 1000;
const IO_LIMIT: Duration = Duration::from_secs(2);
const PROVIDER: &str = "simulator";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::human_listener) struct Profile {
    origin: String,
    engine: String,
    provider: Policy,
    budget: BudgetPolicy,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Keys {
    operator: String,
    provisioner: String,
    host: String,
    access: [u8; 32],
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Host {
    fence: Fence,
    create_token: String,
    id: String,
}

fn host_digest(host: &Host) -> crate::Result<String> {
    Ok(hex::encode(sha2::Sha256::digest(serde_json::to_vec(host)?)))
}

impl Host {
    fn identity(&self) -> Identity {
        Identity {
            fence: self.fence.clone(),
            create_token: self.create_token.clone(),
            id: self.id.clone(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    shortage: String,
    profile: String,
    warm: Option<Host>,
}

fn clock() -> crate::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn pin_engine(path: &Path) -> crate::Result<String> {
    let mut engine = File::open(path)?;
    let mut digest = sha2::Sha256::new();
    std::io::copy(&mut engine, &mut digest)?;
    Ok(hex::encode(digest.finalize()))
}

fn save(path: &Path, value: &impl Serialize) -> crate::Result<()> {
    let parent = path.parent().ok_or_else(|| why("invalid simulator path"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut temporary, value)?;
    temporary.as_file().sync_all()?;
    temporary.persist_noclobber(path)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> crate::Result<T> {
    Ok(serde_json::from_slice(&read_private(path)?)?)
}

fn deadline() -> Instant {
    Instant::now() + IO_LIMIT
}

fn guard(check: &mut impl FnMut() -> bool) -> crate::Result<()> {
    if !check() {
        return Err(why("simulated placement authority ended"));
    }
    Ok(())
}

impl Profile {
    pub(in crate::human_listener) fn offered_project(root: &Path, origin: &str) -> Option<String> {
        let profile: Self = load(&root.join("simulator/profile.json")).ok()?;
        (profile.origin == origin).then_some(profile.provider.project)
    }

    pub(in crate::human_listener) fn availability(
        root: &Path,
        origin: &str,
    ) -> (bool, Option<String>) {
        Backend::open(root)
            .and_then(|mut backend| backend.availability(origin, clock()?))
            .unwrap_or_default()
    }

    pub(in crate::human_listener) fn init(
        root: &Path,
        engine: &Path,
        origin: &str,
        project: &str,
    ) -> crate::Result<()> {
        identifier(project)?;
        let (origin, _) = crate::canonical_origin(origin)?;
        let dir = private_dir(&root.join("simulator"), true)?;
        let mut copied = tempfile::NamedTempFile::new_in(&dir)?;
        let mut source = File::open(engine)?;
        std::io::copy(&mut source, &mut copied)?;
        copied
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o500))?;
        copied.as_file().sync_all()?;
        let engine = pin_engine(copied.path())?;
        copied.persist_noclobber(dir.join("adapter"))?;
        File::open(&dir)?.sync_all()?;
        let mut keys = Keys {
            operator: random()?,
            provisioner: random()?,
            host: random()?,
            access: [0; 32],
        };
        getrandom::fill(&mut keys.access).map_err(|_| why("simulator randomness unavailable"))?;
        let now = clock()?;
        let definition = Definition {
            provider: PROVIDER.into(),
            account: "dev-simulator".into(),
            image: format!("interactive-{engine}"),
            region: "offline".into(),
            machines: [(1, "isolated-turn".into())].into(),
            capabilities: ["egress-none".into(), "fresh-home-workspace".into()].into(),
            unit_cost: 1,
            max_instance_cost: 1,
            max_total_cost: 2,
            max_concurrency: 2,
            provision_until_ms: now + 60 * 60 * 1000,
            instance_expiry_ms: now + PROFILE_LIFETIME,
            resize: false,
        };
        let profile = Self {
            origin: origin.into(),
            engine,
            provider: Policy {
                project: project.into(),
                operator: tixology_identity::public_key(&keys.operator)?,
                generation: 1,
                providers: [(PROVIDER.into(), definition.provider()?)].into(),
                statics: vec![],
            },
            budget: BudgetPolicy {
                project: project.into(),
                owner: "interactive-simulator".into(),
                definition,
                daily_infra_micros: 64,
                daily_model_micros: 64,
                max_model_per_launch_micros: 1,
                max_concurrent: 2,
                max_lifetime_ms: PROFILE_LIFETIME,
                idle_ms: SLOT_IDLE,
            },
        };
        let paths = Paths::new(dir);
        Ledger::create(&paths.provider, &profile.provider)?;
        BudgetLedger::create(&paths.budget, &profile.budget)?;
        Simulator::create_store(&paths.simulator, profile.config(&paths, &keys))?;
        save(&paths.dir.join("keys.json"), &keys)?;
        save(&paths.dir.join("profile.json"), &profile)
    }

    fn config<'a>(&'a self, paths: &'a Paths, keys: &'a Keys) -> SimulatorConfig<'a> {
        SimulatorConfig {
            budget_path: &paths.budget,
            budget: &self.budget,
            provider_path: &paths.provider,
            provider: &self.provider,
            access_key: &keys.access,
        }
    }

    fn digest(&self) -> crate::Result<String> {
        Ok(hex::encode(sha2::Sha256::digest(serde_json::to_vec(self)?)))
    }
}

struct Paths {
    dir: PathBuf,
    provider: PathBuf,
    budget: PathBuf,
    simulator: PathBuf,
}

impl Paths {
    fn new(dir: PathBuf) -> Self {
        Self {
            provider: dir.join("provider.db"),
            budget: dir.join("budget.db"),
            simulator: dir.join("instances.db"),
            dir,
        }
    }
}

struct TurnLock(File);

impl Drop for TurnLock {
    fn drop(&mut self) {
        // SAFETY: the guard owns a valid descriptor for this lock.
        // A concurrent fork can briefly retain the same open file description.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

struct Backend {
    paths: Paths,
    profile: Profile,
    keys: Keys,
    ledger: Ledger,
    budget: BudgetLedger,
    cloud: Cloud<Simulator>,
    _lock: TurnLock,
}

impl Backend {
    fn open(root: &Path) -> crate::Result<Self> {
        let paths = Paths::new(private_dir(&root.join("simulator"), false)?);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(paths.dir.join("turn.lock"))?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(why("simulated placement busy"));
        }
        let lock = TurnLock(lock);
        let profile: Profile = load(&paths.dir.join("profile.json"))?;
        let keys: Keys = load(&paths.dir.join("keys.json"))?;
        let operator = tixology_identity::public_key(&keys.operator)?;
        let provisioner = tixology_identity::public_key(&keys.provisioner)?;
        let host = tixology_identity::public_key(&keys.host)?;
        if operator != profile.provider.operator
            || operator == provisioner
            || operator == host
            || provisioner == host
            || !profile.provider.statics.is_empty()
            || profile.provider.providers.len() != 1
        {
            return Err(why("simulator identity or provider mismatch"));
        }
        let ledger = Ledger::open(&paths.provider, &profile.provider)?;
        let budget = BudgetLedger::open(&paths.budget, &profile.budget)?;
        let api = Simulator::open(&paths.simulator, profile.config(&paths, &keys))?;
        let cloud = Cloud::new(profile.budget.definition.clone(), api)?;
        Ok(Self {
            paths,
            profile,
            keys,
            ledger,
            budget,
            cloud,
            _lock: lock,
        })
    }

    fn availability(&mut self, origin: &str, now: u64) -> crate::Result<(bool, Option<String>)> {
        if self.profile.origin != origin {
            return Ok((false, None));
        }
        let budget = self.budget.status(now)?;
        if budget.killed {
            return Ok((false, None));
        }
        let policy = &self.profile.budget;
        let cold = now < policy.definition.provision_until_ms
            && now < policy.definition.instance_expiry_ms
            && self.ledger.cold_ready(PROVIDER, 1, now)?
            && budget.active < policy.max_concurrent
            && budget
                .infra_micros
                .saturating_add(policy.definition.unit_cost)
                <= policy.daily_infra_micros
            && budget.model_micros < policy.daily_model_micros;
        let warm = (|| -> crate::Result<Option<String>> {
            let host: Host = load(&self.paths.dir.join(READY))?;
            if host.fence.host_key != tixology_identity::public_key(&self.keys.host)?
                || !self.ledger.warm_ready(&host.fence, &host.id, now)?
            {
                return Ok(None);
            }
            let present = self
                .cloud
                .api_mut()
                .idle_instance(&host.identity(), now)
                .is_some();
            present.then(|| host_digest(&host)).transpose()
        })()
        .unwrap_or(None);
        Ok((cold, warm))
    }

    fn authorization(
        &self,
        shortage: &str,
        action: Action,
        now: u64,
    ) -> crate::Result<Authorization> {
        let intent = Intent {
            provider: PROVIDER.into(),
            shortage: shortage.into(),
            nonce: random()?,
            issued_at: now,
            expires_at: now + 5_000,
            action,
        };
        let policy = &self.profile.provider;
        let grant = sign_grant(
            &self.keys.operator,
            Grant {
                issuer: policy.operator.clone(),
                recipient: tixology_identity::public_key(&self.keys.provisioner)?,
                scope: intent.scope(&policy.project, policy.generation),
                permissions: [Permission::Provision].into(),
                issued_at: now,
                expires_at: now + 5_000,
                parent: None,
            },
        )
        .map_err(|_| why("simulator operator could not sign"))?;
        let signed = sign_request(&self.keys.provisioner, intent.request(&grant)?)
            .map_err(|_| why("simulator provisioner could not sign"))?;
        Ok(Authorization {
            intent,
            signed,
            grant,
        })
    }

    fn lifecycle(&mut self, shortage: &str, action: Action) -> crate::Result<Allocation> {
        let now = clock()?;
        let auth = self.authorization(shortage, action, now)?;
        Ok(self.ledger.lifecycle(&auth, now)?)
    }

    fn reconcile(&mut self, shortage: &str) -> crate::Result<Allocation> {
        let now = clock()?;
        let auth = self.authorization(shortage, Action::Reconcile, now)?;
        Ok(self.ledger.reconcile(&auth, now, &mut self.cloud)?)
    }
}

const PENDING: &str = "provider-intent";
const CREATE: &str = "provider-create";
const RELEASED: &str = "provider-released";
const READY: &str = "warm-owner";

pub(in crate::human_listener) struct Run {
    backend: Backend,
    pending: Pending,
    host: Host,
    borrower: Option<Fence>,
}

impl Run {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::human_listener) fn start(
        local: &Local,
        path: &Path,
        origin: &str,
        project: &str,
        control: &Value,
        mode: Mode,
        expected_warm: Option<&str>,
        mut authorized: impl FnMut() -> bool,
    ) -> crate::Result<Self> {
        let mut backend = Backend::open(&local.root)?;
        // Explicit simulator selection cannot target another project, origin,
        // image or engine, even if a separate run credential is valid there.
        if backend.profile.origin != origin
            || backend.profile.provider.project != project
            || backend.profile.engine != pin_engine(&backend.paths.dir.join("adapter"))?
        {
            return Err(why("run does not match the pinned simulator profile"));
        }
        guard(&mut authorized)?;
        let now = clock()?;
        backend.sweep(now)?;
        let warm = match mode {
            Mode::Cold => None,
            Mode::Warm => Some(load::<Host>(&backend.paths.dir.join(READY))?),
        };
        if let Some(expected) = expected_warm
            && warm.as_ref().map(host_digest).transpose()?.as_deref() != Some(expected)
        {
            return Err(why("advertised warm host changed"));
        }
        let pending = Pending {
            shortage: hex::encode(sha2::Sha256::digest(serde_json::to_vec(control)?)),
            profile: backend.profile.digest()?,
            warm,
        };
        // This record survives a process exit before any simulator response.
        save(&path.join(PENDING), &pending)?;
        let demand = Demand {
            shortage: pending.shortage.clone(),
            capabilities: backend.profile.budget.definition.capabilities.clone(),
            units: 1,
            host_key: tixology_identity::public_key(&backend.keys.host)?,
        };
        let now = clock()?;
        let reserve = backend.authorization(&pending.shortage, Action::Reserve(demand), now)?;
        guard(&mut authorized)?;
        let (host, borrower) = if let Some(host) = &pending.warm {
            if host.fence.host_key != tixology_identity::public_key(&backend.keys.host)? {
                return Err(why("warm host identity did not match its pin"));
            }
            let lease = backend.ledger.reserve_warm(&reserve, now, &host.fence)?;
            guard(&mut authorized)?;
            backend.cloud.api_mut().advance_to(clock()?)?;
            backend
                .cloud
                .api_mut()
                .resume_warm(&host.identity(), &lease.fence, deadline())
                .ok_or_else(|| why("simulator could not verify warm isolation"))?;
            (host.clone(), Some(lease.fence))
        } else {
            let row = backend.ledger.reserve_cold(&reserve, now)?;
            let now = clock()?;
            let create = backend.authorization(&pending.shortage, Action::Create, now)?;
            let instance = backend.budget.reserve(
                &BudgetRequest {
                    token: create.operation_key()?,
                    owner: row.fence,
                    principal: backend.profile.budget.owner.clone(),
                    units: 1,
                    model_micros: 1,
                },
                now,
            )?;
            save(&path.join(CREATE), &instance)?;
            guard(&mut authorized)?;
            backend.cloud.api_mut().advance_to(clock()?)?;
            let row = match backend.ledger.provision(&create, now, &mut backend.cloud) {
                Ok(row) => row,
                Err(tixology_agent_provider::Error::Unknown) => {
                    backend.reconcile(&pending.shortage)?
                }
                Err(error) => return Err(error.into()),
            };
            let host = Host {
                fence: row.fence,
                create_token: instance.token,
                id: row
                    .resource
                    .ok_or_else(|| why("simulator returned no exact instance"))?
                    .id,
            };
            guard(&mut authorized)?;
            let now = clock()?;
            let enroll = backend.authorization(&pending.shortage, Action::Enroll, now)?;
            let enrollment = Enrollment {
                fence: host.fence.clone(),
                resource_id: host.id.clone(),
                capabilities: row.demand.capabilities,
                expires_at: (now + SLOT_IDLE).min(instance.placement.expires_at_ms),
            };
            let proof = sign_request(&backend.keys.host, enrollment.request()?)
                .map_err(|_| why("simulator host could not sign"))?;
            backend
                .ledger
                .enroll_initial(&enroll, now, &enrollment, &proof)?;
            guard(&mut authorized)?;
            backend.lifecycle(&pending.shortage, Action::Verify)?;
            (host, None)
        };
        let mut run = Self {
            backend,
            pending,
            host,
            borrower,
        };
        guard(&mut authorized)?;
        if !run.authorizes_use() {
            return Err(why("simulator placement is no longer live"));
        }
        Ok(run)
    }

    pub(in crate::human_listener) fn authorizes_use(&mut self) -> bool {
        let mut check = || -> crate::Result<bool> {
            let now = clock()?;
            self.backend.budget.touch(&self.host.create_token, now)?;
            let api = self.backend.cloud.api_mut();
            api.advance_to(now)?;
            let identity = self.host.identity();
            Ok(match &self.borrower {
                Some(lease) => api.warm_instance(&identity, lease, deadline()).is_some(),
                None => api.enrolled_instance(&identity, deadline()).is_some(),
            })
        };
        check().unwrap_or(false)
    }

    pub(in crate::human_listener) fn settle(
        self,
        path: &Path,
        warm_ready: bool,
    ) -> crate::Result<()> {
        self.backend.settle(path, self.pending, warm_ready)
    }

    pub(in crate::human_listener) fn released(root: &Path, path: &Path) -> crate::Result<bool> {
        if !path.join(PENDING).exists() || path.join(RELEASED).exists() {
            return Ok(true);
        }
        let pending = load(&path.join(PENDING))?;
        Backend::open(root)?.settle(path, pending, false)?;
        Ok(true)
    }

    pub(in crate::human_listener) fn engine(
        root: &Path,
        path: &Path,
    ) -> crate::Result<Option<PathBuf>> {
        if !path.join(PENDING).exists() {
            return Ok(None);
        }
        let dir = private_dir(&root.join("simulator"), false)?;
        let profile: Profile = load(&dir.join("profile.json"))?;
        let intent: Pending = load(&path.join(PENDING))?;
        let executable = dir.join("adapter");
        if profile.digest()? != intent.profile || profile.engine != pin_engine(&executable)? {
            return Err(why("simulator adapter changed"));
        }
        Ok(Some(executable))
    }

    pub(in crate::human_listener) fn sweep(root: &Path) -> crate::Result<()> {
        if root.join("simulator").exists() {
            let mut backend = Backend::open(root)?;
            backend.sweep(clock()?)?;
        }
        Ok(())
    }
}

impl Backend {
    fn lookup(&self, host: &Host) -> Lookup {
        let definition = &self.profile.budget.definition;
        Lookup {
            account: definition.account.clone(),
            region: definition.region.clone(),
            owner: host.fence.clone(),
            key: LookupKey::Instance(host.id.clone()),
            mode: LookupMode::Current,
            operation: host.create_token.clone(),
        }
    }

    fn sweep(&mut self, now: u64) -> crate::Result<()> {
        self.cloud.api_mut().advance_to(now)?;
        self.budget.sweep(self.cloud.api_mut(), now, deadline())?;
        let ready = self.paths.dir.join(READY);
        if !ready.exists() {
            return Ok(());
        }
        let host: Host = load(&ready)?;
        let lookup = self.lookup(&host);
        if self
            .cloud
            .api_mut()
            .lookup(&lookup, deadline())
            .is_some_and(|snapshot| {
                snapshot.lookup == lookup && snapshot.evidence == Evidence::Absent
            })
        {
            let shortage = &host.fence.shortage;
            let mut row = self
                .ledger
                .allocation(shortage)?
                .filter(|row| row.fence == host.fence)
                .ok_or_else(|| why("warm owner changed before expiry reconciliation"))?;
            if row.phase == Phase::Ready {
                row = self.lifecycle(shortage, Action::Drain)?;
            }
            if row.phase == Phase::Drained {
                let now = clock()?;
                let destroy = self.authorization(shortage, Action::Destroy, now)?;
                row = match self.ledger.provision(&destroy, now, &mut self.cloud) {
                    Ok(row) => row,
                    Err(tixology_agent_provider::Error::Unknown) => self.reconcile(shortage)?,
                    Err(error) => return Err(error.into()),
                };
            }
            if matches!(row.phase, Phase::Draining | Phase::Destroying) {
                row = self.reconcile(shortage)?;
            }
            if row.phase == Phase::Absent {
                fs::remove_file(ready)?;
                File::open(&self.paths.dir)?.sync_all()?;
            }
        }
        Ok(())
    }

    fn settle(mut self, path: &Path, pending: Pending, warm_ready: bool) -> crate::Result<()> {
        if path.join(RELEASED).exists() {
            return Ok(());
        }
        if self.profile.digest()? != pending.profile {
            return Err(why("simulator profile changed during custody"));
        }
        let captured: Option<Create> = if path.join(CREATE).exists() {
            Some(load(&path.join(CREATE))?)
        } else {
            None
        };
        let shortage = &pending.shortage;
        if let Some(mut row) = self.ledger.allocation(shortage)? {
            if row.phase == Phase::Reserved {
                row = self.lifecycle(shortage, Action::Cancel)?;
            }
            if row.phase == Phase::Creating {
                let create = captured
                    .as_ref()
                    .ok_or_else(|| why("missing exact simulated create"))?;
                if !row.cancelled {
                    self.lifecycle(shortage, Action::Cancel)?;
                }
                self.cloud
                    .api_mut()
                    .cancel_create(create, deadline())
                    .ok_or_else(|| why("simulator create cancellation is uncertain"))?;
                row = self.reconcile(shortage)?;
            }
            if let Some(host) = pending.warm {
                self.release_warm(shortage, row, &host)?;
            } else if row.phase != Phase::Absent {
                let create = captured
                    .as_ref()
                    .ok_or_else(|| why("missing simulated owner"))?;
                self.release_cold(shortage, row, create, warm_ready)?;
            } else if captured.is_none() {
                self.budget
                    .retire_undispatched_owner(&row.fence, clock()?)?;
            }
        }
        if let Some(create) = captured.as_ref() {
            let retained = self
                .ledger
                .allocation(shortage)?
                .is_some_and(|row| row.phase == Phase::Ready);
            if !retained {
                let now = clock()?;
                self.budget.retire(create, now)?;
                self.sweep(now)?;
            }
        }
        save(&path.join(RELEASED), &pending.profile)
    }

    fn release_warm(
        &mut self,
        shortage: &str,
        mut row: Allocation,
        host: &Host,
    ) -> crate::Result<()> {
        if row.reused_host.as_deref() != Some(&format!("managed:{}", host.fence.shortage)) {
            return Err(why("warm provider lease changed"));
        }
        if row.phase == Phase::InUse {
            row = self.lifecycle(shortage, Action::Drain)?;
        }
        if row.phase == Phase::Draining {
            self.cloud.api_mut().advance_to(clock()?)?;
            // A missing warm slot never marks a different instance drained.
            // Reconciliation alone may still prove terminal absence.
            self.cloud
                .api_mut()
                .drain_warm(&host.identity(), &row.fence, deadline());
            row = self.reconcile(shortage)?;
        }
        if row.phase == Phase::Drained {
            row = self.lifecycle(shortage, Action::Release)?;
        }
        if row.phase != Phase::Absent {
            return Err(why("warm provider lease is still held"));
        }
        Ok(())
    }

    fn release_cold(
        &mut self,
        shortage: &str,
        mut row: Allocation,
        create: &Create,
        warm_ready: bool,
    ) -> crate::Result<()> {
        if row.fence != create.owner || row.reused_host.is_some() {
            return Err(why("cold provider owner changed"));
        }
        let ready = self.paths.dir.join(READY);
        if row.phase == Phase::Ready && ready.exists() {
            let previous: Host = load(&ready)?;
            if previous.fence == row.fence {
                return Ok(());
            }
        }
        if matches!(
            row.phase,
            Phase::Created | Phase::Enrolled | Phase::Ready | Phase::InUse
        ) {
            row = self.lifecycle(shortage, Action::Drain)?;
        }
        if row.phase == Phase::Draining {
            let host = Host {
                fence: row.fence.clone(),
                id: row
                    .resource
                    .as_ref()
                    .ok_or_else(|| why("missing exact cold resource"))?
                    .id
                    .clone(),
                create_token: create.token.clone(),
            };
            self.cloud.api_mut().drain(&host.identity(), deadline());
            row = self.reconcile(shortage)?;
        }
        if row.phase == Phase::Drained && warm_ready && !row.cancelled && !ready.exists() {
            let host = Host {
                fence: row.fence.clone(),
                id: row
                    .resource
                    .as_ref()
                    .ok_or_else(|| why("missing exact settled resource"))?
                    .id
                    .clone(),
                create_token: create.token.clone(),
            };
            save(&ready, &host)?;
            self.lifecycle(shortage, Action::Release)?;
            return Ok(());
        }
        if row.phase == Phase::Drained {
            let now = clock()?;
            let destroy = self.authorization(shortage, Action::Destroy, now)?;
            row = match self.ledger.provision(&destroy, now, &mut self.cloud) {
                Ok(row) => row,
                Err(tixology_agent_provider::Error::Unknown) => self.reconcile(shortage)?,
                Err(error) => return Err(error.into()),
            };
        }
        if row.phase == Phase::Destroying {
            row = self.reconcile(shortage)?;
        }
        if row.phase != Phase::Absent {
            return Err(why("cold provider lease is still held"));
        }
        if ready.exists() && load::<Host>(&ready)?.fence == row.fence {
            fs::remove_file(ready)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_closes_a_budget_hold_created_before_the_receipt() -> crate::Result<()> {
        let temporary = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root = temporary.path().canonicalize()?;
        Profile::init(
            &root,
            Path::new("/bin/sh"),
            "http://127.0.0.1:12345",
            "demo",
        )?;
        let mut backend = Backend::open(&root)?;
        let path = private_dir(&root.join("turn"), true)?;
        let shortage = "interrupted";
        let now = clock()?;
        let demand = Demand {
            shortage: shortage.into(),
            units: 1,
            capabilities: backend.profile.budget.definition.capabilities.clone(),
            host_key: tixology_identity::public_key(&backend.keys.host)?,
        };
        let reserve = backend.authorization(shortage, Action::Reserve(demand), now)?;
        let row = backend.ledger.reserve_cold(&reserve, now)?;
        let pending = Pending {
            shortage: shortage.into(),
            profile: backend.profile.digest()?,
            warm: None,
        };
        save(&path.join(PENDING), &pending)?;
        let auth = backend.authorization(shortage, Action::Create, now)?;
        let request = BudgetRequest {
            token: auth.operation_key()?,
            owner: row.fence,
            principal: backend.profile.budget.owner.clone(),
            units: 1,
            model_micros: 1,
        };
        backend.budget.reserve(&request, now)?;
        assert_eq!(backend.budget.status(now)?.active, 1);
        drop(backend);

        assert!(Run::released(&root, &path)?);
        let mut reopened = Backend::open(&root)?;
        let now = clock()?;
        let status = reopened.budget.status(now)?;
        assert_eq!(
            (status.active, status.infra_micros, status.model_micros),
            (0, 0, 0)
        );
        assert!(reopened.budget.reserve(&request, now).is_err());
        assert!(path.join(RELEASED).exists());
        Ok(())
    }

    #[test]
    fn pairing_reports_cold_window_boundary_and_no_unretained_warm_host() -> crate::Result<()> {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root = dir.path().canonicalize()?;
        let origin = "http://127.0.0.1:12345";
        Profile::init(&root, Path::new("/bin/sh"), origin, "demo")?;
        let mut backend = Backend::open(&root)?;
        let deadline = backend.profile.budget.definition.provision_until_ms;
        assert_eq!(backend.availability(origin, deadline - 1)?, (true, None));
        assert_eq!(backend.availability(origin, deadline)?, (false, None));
        assert_eq!(
            backend.availability("http://127.0.0.1:12346", deadline - 1)?,
            (false, None)
        );
        Ok(())
    }

    #[test]
    fn backend_releases_lock_even_if_the_descriptor_is_inherited() -> crate::Result<()> {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let root = dir.path().canonicalize()?;
        Profile::init(
            &root,
            Path::new("/bin/sh"),
            "http://127.0.0.1:12345",
            "demo",
        )?;
        let backend = Backend::open(&root)?;
        let inherited = backend._lock.0.try_clone()?;
        assert!(Backend::open(&root).is_err());
        drop(backend);
        assert!(Backend::open(&root).is_ok());
        drop(inherited);
        Ok(())
    }

    #[test]
    fn sweeper_recovers_each_interrupted_retirement_phase() -> crate::Result<()> {
        for cut in [Phase::Ready, Phase::Draining, Phase::Absent] {
            let dir = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()?;
            let root = dir.path().canonicalize()?;
            let origin = "http://127.0.0.1:12345";
            let engine = PathBuf::from("/bin/sh");
            Profile::init(&root, &engine, origin, "demo")?;
            let local = Local {
                root: root.clone(),
                config: crate::human_listener::Config {
                    listener: "test".into(),
                    engine,
                    auto: false,
                    placement: placement::Placement::Local,
                },
                draining: AtomicBool::new(false),
                clients: AtomicUsize::new(0),
            };
            let path = private_dir(&root.join("first"), true)?;
            let run = Run::start(
                &local,
                &path,
                origin,
                "demo",
                &json!("first"),
                Mode::Cold,
                None,
                || true,
            )?;
            run.settle(&path, true)?;
            let mut backend = Backend::open(&root)?;
            let ready = backend.paths.dir.join(READY);
            let Host { fence, .. } = load(&ready)?;
            let create = load::<Create>(&path.join(CREATE))?;
            let now = clock()?;
            backend.budget.retire(&create, now)?;
            backend.cloud.api_mut().advance_to(now)?;
            assert_eq!(
                backend
                    .budget
                    .sweep(backend.cloud.api_mut(), now, deadline())?
                    .closed,
                1
            );
            if matches!(cut, Phase::Draining | Phase::Absent) {
                backend.lifecycle(&fence.shortage, Action::Drain)?;
            }
            if cut == Phase::Absent {
                backend.reconcile(&fence.shortage)?;
            }
            backend.sweep(clock()?)?;
            assert!(!ready.exists());
            drop(backend);
            let path = private_dir(&root.join("second"), true)?;
            let run = Run::start(
                &local,
                &path,
                origin,
                "demo",
                &json!("second"),
                Mode::Cold,
                None,
                || true,
            )?;
            run.settle(&path, false)?;
        }
        Ok(())
    }
}

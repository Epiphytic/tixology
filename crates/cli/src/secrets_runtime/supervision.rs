//! Checkouts owned by a local supervisor. Readiness never requests a credential.
use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, OpenOptions, TryLockError},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
};

const MAX_CHECKOUTS: usize = 64;
const STATE_LIMIT: usize = 128 * 1024;
const CURRENT_VERSION: u8 = 1;
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
pub(super) const PROBE_INTERVAL: Duration = Duration::from_secs(2);
const EXPIRY_MARGIN: i64 = 2;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
enum ScopeKind {
    Root,
    Project,
    Task,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Checkout {
    scope_kind: ScopeKind,
    scope_path: String,
    pub reference: String,
    ttl: i64,
    #[serde(default)]
    deployment_wide: bool,
}

impl Checkout {
    fn scope(&self) -> (ScopeKind, &str, &str) {
        (self.scope_kind, &self.scope_path, &self.reference)
    }

    fn valid(&self) -> bool {
        (12..=3600).contains(&self.ttl)
            && validate_id(&self.reference).is_ok()
            && (!self.deployment_wide || self.scope_kind == ScopeKind::Root)
            && match self.scope_kind {
                ScopeKind::Task => validate_id(&self.scope_path).is_ok(),
                ScopeKind::Project | ScopeKind::Root => self.scope_path.is_empty(),
            }
    }

    fn request<T: serde::de::DeserializeOwned>(
        &self,
        target: &Target<'_>,
        action: &str,
        generation: Option<&str>,
    ) -> std::result::Result<T, AuthorityFailure> {
        let route = format!("/secrets/{action}");
        let request = Request::post(
            if self.deployment_wide {
                format!("{}{route}", setup::AUTHORITY)
            } else {
                route
            },
            json!({
                "scope_kind":self.scope_kind, "scope_path":self.scope_path,
                "reference":self.reference, "ttl":self.ttl, "checkout_generation":generation,
            }),
        );
        if self.deployment_wide {
            let (origin, _) = crate::canonical_origin(target.origin)
                .map_err(|_| AuthorityFailure::Unavailable)?;
            let url = Url::parse(&format!("{origin}{}", request.route))
                .map_err(|_| AuthorityFailure::Unavailable)?;
            checked_request_at(target.credentials, request, url)
        } else {
            target.checked_request(request)
        }
    }
}

fn secure_open(path: &Path, create: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || !private_metadata(&metadata) {
        return Err(io::Error::other(
            "provider state files must be owner-only regular files",
        ));
    }
    Ok(file)
}

fn private_metadata(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid has no preconditions.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
}

pub(super) fn configuration(path: &Path) -> Output<Vec<Checkout>> {
    let file = secure_open(path, false)
        .map_err(|_| input_error("checkout configuration must be an owner-only regular file"))?;
    let mut bytes = Vec::new();
    file.take(MAX_BODY as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.len() > MAX_BODY {
        return Err(input_error("checkout configuration exceeds 64 KiB"));
    }
    let mut checkouts: Vec<Checkout> = serde_json::from_slice(&bytes)
        .map_err(|_| input_error("expected a JSON array of scoped checkouts"))?;
    if checkouts.len() > MAX_CHECKOUTS || checkouts.iter().any(|checkout| !checkout.valid()) {
        return Err(input_error(
            "invalid checkout scope, reference or TTL; use at most 64 entries and TTLs from 12 to 3600 seconds",
        ));
    }
    checkouts.sort_by(|a, b| a.scope().cmp(&b.scope()));
    if checkouts
        .windows(2)
        .any(|pair| pair[0].scope() == pair[1].scope())
    {
        return Err(input_error(
            "duplicate scope and reference in checkout configuration",
        ));
    }
    Ok(checkouts)
}

#[derive(Deserialize, Serialize)]
struct Receipt {
    checkout_generation: String,
    expires_at: i64,
}

#[derive(Deserialize, Serialize)]
struct Owned {
    checkout: Checkout,
    receipt: Receipt,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    configuration: String,
    owned: Vec<Owned>,
    ready_until: i64,
    recipients: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    scoped: BTreeMap<String, bool>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            version: CURRENT_VERSION,
            configuration: String::new(),
            owned: Vec::new(),
            ready_until: 0,
            recipients: BTreeMap::new(),
            scoped: BTreeMap::new(),
        }
    }
}

struct Slot(PathBuf);

impl Slot {
    fn new(deployment: &str, manager: &str) -> Output<Self> {
        let token = Sha256::digest(format!("{deployment}\n{manager}"));
        let base = crate::trace_store::state_home().ok_or_else(|| {
            input_error("set an absolute XDG_STATE_HOME or HOME for provider readiness")
        })?;
        Ok(Self(
            base.join("tixology/secret-providers")
                .join(hex::encode(token)),
        ))
    }

    fn lock(&self, create: bool) -> io::Result<Option<File>> {
        if create {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.0)?;
        }
        let metadata = fs::symlink_metadata(&self.0)?;
        if !metadata.is_dir() || !private_metadata(&metadata) {
            return Err(io::Error::other(
                "provider state directory must be owner-only",
            ));
        }
        let file = secure_open(&self.0.join("lock"), create)?;
        let lock = if create {
            match file.try_lock() {
                Err(TryLockError::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(25));
                    file.try_lock()
                }
                result => result,
            }
        } else {
            file.try_lock_shared()
        };
        match lock {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    fn read(&self) -> io::Result<State> {
        let path = self.0.join("state.json");
        let file = match secure_open(&path, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(STATE_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > STATE_LIMIT {
            return Err(io::Error::other("provider state exceeds size limit"));
        }
        let state: State = serde_json::from_slice(&bytes)?;
        if state.version != CURRENT_VERSION {
            return Err(io::Error::other("unsupported provider state version"));
        }
        Ok(state)
    }

    fn write(&self, state: &State) -> Output<()> {
        let bytes = serde_json::to_vec(state).map_err(failure)?;
        if bytes.len() > STATE_LIMIT {
            return Err(failure("provider state exceeds size limit"));
        }
        let state_error = |_| failure("could not write private provider state");
        let mut temporary = tempfile::NamedTempFile::new_in(&self.0).map_err(state_error)?;
        temporary.write_all(&bytes).map_err(state_error)?;
        temporary.as_file().sync_all().map_err(state_error)?;
        temporary
            .persist(self.0.join("state.json"))
            .map_err(|_| failure("could not save private provider state"))?;
        File::open(&self.0)
            .and_then(|directory| directory.sync_all())
            .map_err(state_error)?;
        Ok(())
    }

    fn running(&self) -> Option<State> {
        if self.lock(false).ok()?.is_some() {
            return None;
        }
        self.read().ok()
    }
}

pub(super) fn lock_legacy(target: &Target<'_>) -> Output<File> {
    let slot = Slot::new(&target.deployment, &target.key)?;
    let guard = slot.lock(true).map_err(failure)?.ok_or_else(|| {
        failure("a secret provider already runs for this project and manager on this host")
    })?;
    let mut state = slot.read().map_err(failure)?;
    if state.ready_until != 0 {
        state.ready_until = 0;
        slot.write(&state)?;
    }
    Ok(guard)
}

pub(super) struct Supervision {
    slot: Slot,
    _guard: File,
    state: State,
    relay_until: i64,
}

impl Supervision {
    pub(super) fn start(
        target: &Target<'_>,
        checkouts: Vec<Checkout>,
        recipe_digest: [u8; 32],
        recipients: BTreeMap<String, BTreeSet<String>>,
        scoped: BTreeMap<String, bool>,
        check_reconciled: impl FnOnce(&BTreeMap<String, BTreeSet<String>>) -> Output<()>,
    ) -> Output<Option<Self>> {
        let config = serde_json::to_vec(&(recipe_digest, &checkouts)).map_err(failure)?;
        let configuration = hex::encode(Sha256::digest(config));
        let slot = Slot::new(&target.deployment, &target.key)?;
        let Some(guard) = slot.lock(true).map_err(failure)? else {
            if slot.read().is_ok_and(|state| {
                state.configuration == configuration
                    && state.ready_until > now().unwrap_or(i64::MAX)
            }) {
                print_status("reused")?;
                return Ok(None);
            }
            return Err(failure(
                "another provider holds this local manager slot; check its configuration and readiness",
            ));
        };

        check_reconciled(&recipients)?;
        let mut state = slot.read().map_err(failure)?;
        let current = now()?;
        state
            .owned
            .retain(|entry| entry.receipt.expires_at > current);
        if state
            .owned
            .iter()
            .any(|entry| !checkouts.contains(&entry.checkout))
        {
            return Err(failure(
                "previous supervisor checkouts remain active; restart with the same checkout configuration or wait for expiry",
            ));
        }
        state.configuration = configuration;
        state.ready_until = 0;
        state.recipients = recipients;
        state.scoped = scoped;
        let mut managed = Self {
            slot,
            _guard: guard,
            state,
            relay_until: 0,
        };
        managed.slot.write(&managed.state)?;
        if let Err(error) = managed.acquire(target, checkouts) {
            if managed.finish(target).is_err() {
                return Err(failure(
                    "provider setup failed and checkout release could not be confirmed; restart with the same configuration or wait for expiry",
                ));
            }
            return Err(error);
        }
        Ok(Some(managed))
    }

    fn acquire(&mut self, target: &Target<'_>, checkouts: Vec<Checkout>) -> Output<()> {
        for checkout in checkouts {
            let previous = self
                .state
                .owned
                .iter()
                .position(|entry| entry.checkout == checkout);
            let receipt = match previous {
                Some(index) => {
                    let generation = &self.state.owned[index].receipt.checkout_generation;
                    match checkout.request(target, "renew", Some(generation)) {
                        Ok(receipt) => Ok(receipt),
                        Err(AuthorityFailure::Denied) => checkout.request(target, "checkout", None),
                        Err(error) => Err(error),
                    }
                }
                None => checkout.request(target, "checkout", None),
            }.map_err(|error| match error {
                AuthorityFailure::Ineligible => error.error(),
                AuthorityFailure::Denied => failure(format!(
                    "checkout unavailable for {}; verify its designation, scope and current manager", checkout.reference
                )),
                AuthorityFailure::Unavailable => failure(format!(
                    "checkout could not be confirmed for {}; retry with the same configuration or wait for expiry", checkout.reference
                )),
            })?;
            let entry = Owned { checkout, receipt };
            if let Some(index) = previous {
                self.state.owned[index] = entry;
            } else {
                self.state.owned.push(entry);
            }
            self.slot.write(&self.state)?;
        }
        Ok(())
    }

    pub(super) fn renew_due(&mut self, target: &Target<'_>, current: i64) -> Output<()> {
        let mut changed = false;
        for entry in &mut self.state.owned {
            if entry
                .receipt
                .expires_at
                .saturating_sub(entry.checkout.ttl / 2)
                > current
            {
                continue;
            }
            let generation = &entry.receipt.checkout_generation;
            let receipt: Receipt = match entry.checkout.request(target, "renew", Some(generation)) {
                Ok(receipt) => receipt,
                Err(AuthorityFailure::Unavailable)
                    if entry.receipt.expires_at.saturating_sub(EXPIRY_MARGIN) > now()? =>
                {
                    continue;
                }
                Err(_) => {
                    return Err(failure(format!(
                        "could not renew checkout for {}; check connectivity and designation",
                        entry.checkout.reference
                    )));
                }
            };
            if receipt.checkout_generation != *generation {
                return Err(failure(
                    "renewal returned an unexpected checkout generation",
                ));
            }
            entry.receipt = receipt;
            changed = true;
        }
        if changed {
            self.publish()?;
        }
        Ok(())
    }

    pub(super) fn serves(&self, binding: &SecretBinding) -> bool {
        self.state.owned.iter().any(|entry| {
            entry.checkout.reference == binding.reference
                && entry.receipt.checkout_generation == binding.checkout_generation
        })
    }

    pub(super) fn ready(&mut self, current: i64) -> Output<()> {
        self.relay_until = current + PROBE_TIMEOUT.as_secs() as i64;
        self.publish()
    }

    pub(super) fn disconnected(&mut self) -> Output<()> {
        self.relay_until = 0;
        self.publish()
    }

    fn publish(&mut self) -> Output<()> {
        self.state.ready_until = self
            .state
            .owned
            .iter()
            .map(|entry| entry.receipt.expires_at.saturating_sub(EXPIRY_MARGIN))
            .fold(self.relay_until, i64::min);
        self.slot.write(&self.state)
    }

    pub(super) fn finish(&mut self, target: &Target<'_>) -> Output<()> {
        let unready = self.disconnected();
        self.state.owned.retain(|entry| {
            matches!(
                entry.checkout.request::<Value>(
                    target,
                    "release",
                    Some(&entry.receipt.checkout_generation)
                ),
                Err(AuthorityFailure::Unavailable)
            )
        });
        self.slot.write(&self.state)?;
        unready?;
        if self.state.owned.is_empty() {
            Ok(())
        } else {
            Err(failure(
                "provider stopped but checkout release could not be confirmed; restart with the same configuration or wait for expiry",
            ))
        }
    }
}

pub(super) fn print_status(status: &str) -> Output<()> {
    writeln!(io::stdout().lock(), "{}", json!({"status":status})).map_err(failure)
}

#[derive(Deserialize)]
struct Predispatch {
    task: String,
    revision: i64,
    references: Vec<Selection>,
}

#[derive(Deserialize)]
struct Selection {
    reference: String,
    status: Option<String>,
    manager: Option<String>,
    checkout_generation: Option<String>,
    checkout_expires_at: Option<i64>,
}

impl Selection {
    fn live(&self, deployment: &str, worker: &str, current: i64) -> bool {
        self.live_state(deployment, worker, current).is_some()
    }

    fn live_state(&self, deployment: &str, worker: &str, current: i64) -> Option<State> {
        let (Some(manager), Some(generation), Some(expiry)) = (
            &self.manager,
            &self.checkout_generation,
            self.checkout_expires_at,
        ) else {
            return None;
        };
        if !lowercase_key(manager) || expiry.saturating_sub(EXPIRY_MARGIN) <= current {
            return None;
        }
        Slot::new(deployment, manager)
            .ok()
            .and_then(|slot| slot.running())
            .filter(|state| {
                state.ready_until > current
                    && state
                        .recipients
                        .get(&self.reference)
                        .is_some_and(|keys| keys.contains(worker))
                    && state.owned.iter().any(|entry| {
                        entry.checkout.reference == self.reference
                            && entry.receipt.checkout_generation == *generation
                            && entry.receipt.expires_at.saturating_sub(EXPIRY_MARGIN) > current
                    })
            })
    }
}

fn lowercase_key(key: &str) -> bool {
    key.len() == 64
        && key
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Deserialize)]
struct ClaimCatalog {
    revision: i64,
    expires_at: i64,
    required: Vec<String>,
    catalog: Vec<ClaimSelection>,
}

#[derive(Deserialize)]
struct ClaimSelection {
    available: bool,
    max_ttl: Option<i64>,
    #[serde(flatten)]
    selection: Selection,
}

pub(crate) fn claim_readiness(
    origin: &str,
    project: &str,
    credentials: &Credentials,
    ticket: &str,
    generation: &str,
    revision: i64,
) -> Output<()> {
    let catalog = claim_catalog(origin, project, credentials, ticket, generation, revision)?;
    let worker = credentials.public_key().map_err(input_error)?;
    let deployment = deployment(origin, project)?;
    let current = now()?;
    let status = if catalog.required.is_empty() {
        "not_required"
    } else if catalog.expires_at.saturating_sub(EXPIRY_MARGIN) > current
        && catalog.required.iter().all(|reference| {
            catalog.catalog.iter().any(|entry| {
                entry.available
                    && &entry.selection.reference == reference
                    && entry.selection.live(&deployment, &worker, current)
            })
        })
    {
        "ready"
    } else {
        "unavailable"
    };
    print_status(status)?;
    if status == "unavailable" {
        return Err(failure(
            "required task secrets are unavailable; verify recipient policy and the supervised provider",
        ));
    }
    Ok(())
}

fn claim_catalog(
    origin: &str,
    project: &str,
    credentials: &Credentials,
    ticket: &str,
    generation: &str,
    revision: i64,
) -> Output<ClaimCatalog> {
    validate_id(ticket).map_err(input_error)?;
    if revision < 1 || !lowercase_key(generation) || !credentials.is_nostr() {
        return Err(input_error(
            "claim readiness requires a signed claim generation and pinned work revision",
        ));
    }
    let request = Request::new(
        Method::GET,
        format!("/tasks/{ticket}/secrets?lease_generation={generation}&revision={revision}"),
        None,
    );
    let url = request.url(origin, project).map_err(input_error)?;
    let catalog: ClaimCatalog =
        checked_request_at(credentials, request, url).map_err(|error| match error {
            AuthorityFailure::Ineligible => error.error(),
            _ => failure("could not verify the signed claim and its pinned secret references"),
        })?;
    if catalog.revision != revision {
        return Err(failure(
            "secret catalog did not match the pinned work revision",
        ));
    }
    Ok(catalog)
}

pub(super) struct ManagedReference {
    pub(super) reference: String,
    pub(super) manager: String,
    pub(super) checkout_generation: String,
    pub(super) expires_at: i64,
}

pub(super) fn managed_provider_ready(binding: &SecretBinding, prefetch: bool) -> bool {
    let selection = Selection {
        reference: binding.reference.clone(),
        status: None,
        manager: Some(binding.manager.clone()),
        checkout_generation: Some(binding.checkout_generation.clone()),
        checkout_expires_at: Some(binding.expires_at),
    };
    now().is_ok_and(|current| {
        selection
            .live_state(&binding.deployment, &binding.worker, current)
            .and_then(|state| state.scoped.get(&binding.reference).copied())
            .is_some_and(|allowed| !prefetch || allowed)
    })
}

pub(super) fn managed_references(
    target: &Target<'_>,
    ticket: &str,
    generation: &str,
    revision: i64,
) -> Output<Vec<ManagedReference>> {
    let catalog = claim_catalog(
        target.origin,
        target.project,
        target.credentials,
        ticket,
        generation,
        revision,
    )?;
    let unavailable = || failure("required scoped secret provider or checkout is unavailable");
    let current = now()?;
    let references = catalog.required.into_iter().collect::<BTreeSet<_>>();
    if references.len() > MAX_CHECKOUTS {
        return Err(unavailable());
    }
    references
        .into_iter()
        .map(|reference| {
            validate_id(&reference).map_err(|_| unavailable())?;
            let entry = catalog
                .catalog
                .iter()
                .find(|entry| entry.available && entry.selection.reference == reference)
                .ok_or_else(unavailable)?;
            let selected = &entry.selection;
            let ttl = entry
                .max_ttl
                .filter(|ttl| (1..=3600).contains(ttl))
                .ok_or_else(unavailable)?;
            let expires_at = catalog
                .expires_at
                .min(selected.checkout_expires_at.ok_or_else(unavailable)?)
                .min(current.saturating_add(ttl));
            if expires_at.saturating_sub(EXPIRY_MARGIN) <= current {
                return Err(unavailable());
            }
            Ok(ManagedReference {
                reference,
                manager: selected.manager.clone().ok_or_else(unavailable)?,
                checkout_generation: selected
                    .checkout_generation
                    .clone()
                    .ok_or_else(unavailable)?,
                expires_at,
            })
        })
        .collect()
}

pub(crate) fn task_readiness(
    origin: &str,
    project: &str,
    credentials: &Credentials,
    ticket: &str,
    worker: &str,
    expected_revision: Option<i64>,
) -> Output<()> {
    validate_id(ticket).map_err(input_error)?;
    check_principal(worker).map_err(input_error)?;
    if expected_revision.is_some_and(|revision| revision < 1) {
        return Err(input_error("expected revision must be positive"));
    }
    let request = Request::post(
        format!("/tasks/{ticket}/secret-readiness"),
        json!({"worker":worker,"expected_revision":expected_revision}),
    );
    let url = request.url(origin, project).map_err(input_error)?;
    let result: Predispatch = checked_request_at(credentials, request, url)
        .map_err(|_| failure("could not verify the task references; check task revision, read access and scoped secrets-manage authority"))?;
    if result.task != ticket
        || result.revision < 1
        || expected_revision.is_some_and(|revision| revision != result.revision)
    {
        return Err(failure(
            "task readiness response did not match the requested work",
        ));
    }
    let deployment = deployment(origin, project)?;
    let current = now()?;
    let mut all_ready = true;
    let mut references = Vec::new();
    for entry in result.references {
        let status = match entry.status.as_deref() {
            Some("checked_out") if entry.live(&deployment, worker, current) => "ready",
            Some("checked_out") => "provider_not_ready",
            Some("checkout_unavailable") => "checkout_unavailable",
            _ => return Err(failure("invalid task secret readiness response")),
        };
        all_ready &= status == "ready";
        references.push(json!({"reference":entry.reference,"status":status}));
    }
    let status = if references.is_empty() {
        "not_required"
    } else if all_ready {
        "ready"
    } else {
        "unavailable"
    };
    writeln!(
        io::stdout().lock(),
        "{}",
        json!({
            "status":status, "task":ticket, "revision":result.revision, "references":references,
        })
    )
    .map_err(failure)?;
    if all_ready {
        Ok(())
    } else {
        Err(failure(
            "required secret providers are unavailable; verify the scoped designation and checkouts on this supervisor host",
        ))
    }
}

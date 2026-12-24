//! Trusted delegated credential helpers. The manager journal contains operation
//! metadata only. The helper owns the provider's retained credential and its
//! atomic replacement in the operating-system credential store.
use super::*;
use crate::secrets_runtime::managed::consumer::{Consumer, secure_artifact};
use serde::{Deserializer, Serialize};
use std::os::unix::process::CommandExt;
use std::{
    cell::RefCell,
    fs::{self, File},
};

const MIN_LIFETIME: i64 = 2;
const MAX_LIFETIME: i64 = 300;
const MAX_CONFIG: usize = 16 * 1024;
const COMMAND_SECONDS: u32 = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    consent: bool,
    provider: String,
    account: String,
    allowlist: PathBuf,
    allowlist_sha256: String,
    state_directory: PathBuf,
    argv_sha256: String,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Allowlist {
    version: u8,
    providers: BTreeSet<String>,
}

pub(super) struct Helper {
    config: Config,
    command: Consumer,
    journal: Account,
    owner: Option<Owner>,
    revocation_retries: RefCell<BTreeMap<String, RevocationRetry>>,
}

enum RevocationRetry {
    Record,
    Cleanup(PathBuf),
}

fn unavailable() -> CliError {
    failure("delegated credential helper unavailable")
}

impl Helper {
    pub(super) fn configured(argv: Vec<String>, value: &str) -> Output<Self> {
        let config: Config = serde_json::from_str(value).map_err(|_| invalid_recipe())?;
        validate_id(&config.provider).map_err(|_| invalid_recipe())?;
        validate_id(&config.account).map_err(|_| invalid_recipe())?;
        let canonical = serde_json::to_vec(&argv).map_err(|_| invalid_recipe())?;
        if !config.consent || hex::encode(Sha256::digest(canonical)) != config.argv_sha256 {
            return Err(invalid_recipe());
        }
        config.permitted()?;
        let command: Consumer = serde_json::from_value(json!({
            "argv":argv,"sha256":config.sha256,"timeout_seconds":COMMAND_SECONDS
        }))
        .map_err(|_| invalid_recipe())?;
        command.verify()?;
        let journal = Account::configured(&config)?;
        Ok(Self {
            config,
            command,
            journal,
            owner: None,
            revocation_retries: RefCell::default(),
        })
    }

    fn command(&self, operation: &str, action: Action) -> Output<Command> {
        if action == Action::Issue {
            self.config.permitted()?;
        }
        self.command.verify()?;
        let mut command = Command::new(&self.command.argv[0]);
        command
            .args(&self.command.argv[1..])
            .current_dir("/")
            .env_clear()
            .env("TIX_SECRET_OPERATION_ID", operation)
            .env("TIX_SECRET_PROVIDER", &self.config.provider)
            .env("TIX_SECRET_ACCOUNT", &self.config.account)
            .env("TIX_SECRET_ACTION", action.label())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        Ok(command)
    }

    pub(super) fn issue(
        &self,
        operation: &str,
        deadline: i64,
    ) -> std::result::Result<ProviderResult, RunFailure> {
        let cutoff = cutoff(now()?, deadline)?;
        let mut command = self.command(operation, Action::Issue)?;
        self.journal.run(operation, Action::Issue, || {
            let (marker, created) = self
                .journal
                .record_revocation(operation, self.owner.as_ref())?;
            if !created {
                return Err(RunFailure::Deferred);
            }
            let child = match command
                .stdout(Stdio::piped())
                .env("TIX_SECRET_EXPIRES_BY", cutoff.to_string())
                .spawn()
            {
                Ok(child) => child,
                Err(_) => {
                    self.journal.finish_revocation(&marker)?;
                    return Err(RunFailure::Deferred);
                }
            };
            let bytes = provider_output(child, Some(cutoff)).map_err(|_| RunFailure::Uncertain)?;
            let timestamp = now().map_err(|_| RunFailure::Uncertain)?;
            let mut result =
                resolve(&bytes, timestamp, cutoff).map_err(|_| RunFailure::Uncertain)?;
            Ok(ProviderResult {
                bundle: Bundle::Value {
                    value: std::mem::take(&mut *result.value),
                },
                expires_at: Some(result.expires_at),
                revoke_handle: Some(operation.to_owned()),
            })
        })
    }

    pub(super) fn start_owner(&mut self) -> Output<()> {
        self.journal.check_reconciled()?;
        let token = random_id()?;
        let path = self.journal.owner_path(&token);
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|_| unavailable())?;
        let owner = Owner { token, path, guard };
        owner.guard.try_lock().map_err(|_| unavailable())?;
        self.owner = Some(owner);
        Ok(())
    }

    #[cfg(test)]
    fn check_reconciled(&self) -> Output<()> {
        self.journal.check_reconciled()
    }

    pub(super) fn revoke(&self, operation: &str, version: &str) -> Revocation {
        self.revoke_until(operation, version, provider_deadline(None))
    }

    pub(super) fn revoke_until(
        &self,
        operation: &str,
        version: &str,
        deadline: Instant,
    ) -> Revocation {
        self.revoke_with(
            operation,
            deadline,
            |status, stage| {
                eprintln!(
                    "{}",
                    json!({
                        "outcome":status,"request_id":operation,"recipe_version":version,
                        "journal_stage":stage,"at":now().ok(),
                    })
                );
            },
            |marker| self.journal.finish_revocation(marker),
        )
    }

    fn revoke_with(
        &self,
        operation: &str,
        deadline: Instant,
        mut report: impl FnMut(&str, &str),
        finish: impl FnOnce(&Path) -> Output<()>,
    ) -> Revocation {
        let pending = self.revocation_retries.borrow_mut().remove(operation);
        if let Some(RevocationRetry::Cleanup(marker)) = pending {
            if finish(&marker).is_err() {
                self.revocation_retries
                    .borrow_mut()
                    .insert(operation.to_owned(), RevocationRetry::Cleanup(marker));
                return Revocation::Deferred;
            }
            report("revoke_journal_recovered", "remove_marker");
            return Revocation::Complete;
        }
        let Ok((marker, _)) = self
            .journal
            .record_revocation(operation, self.owner.as_ref())
        else {
            if pending.is_none() {
                report("revoke_journal_unavailable", "record_marker");
            }
            self.revocation_retries
                .borrow_mut()
                .insert(operation.to_owned(), RevocationRetry::Record);
            return Revocation::Deferred;
        };
        if matches!(pending, Some(RevocationRetry::Record)) {
            report("revoke_journal_recovered", "record_marker");
        }
        let result = self
            .command(operation, Action::Revoke)
            .map_err(|_| RunFailure::Deferred)
            .and_then(|mut command| {
                self.journal.run(operation, Action::Revoke, || {
                    if Instant::now() >= deadline {
                        return Err(RunFailure::Deferred);
                    }
                    let child = command.spawn().map_err(|_| RunFailure::Deferred)?;
                    wait_until(child, provider_deadline(None), true)
                        .map_err(|_| RunFailure::Uncertain)
                })
            });
        match result {
            Ok(()) | Err(RunFailure::Recorded) => {
                if finish(&marker).is_err() {
                    report("revoke_journal_unavailable", "remove_marker");
                    self.revocation_retries
                        .borrow_mut()
                        .insert(operation.to_owned(), RevocationRetry::Cleanup(marker));
                    return Revocation::Deferred;
                }
                Revocation::Complete
            }
            Err(RunFailure::Deferred) => Revocation::Deferred,
            Err(RunFailure::Uncertain) => Revocation::Uncertain,
        }
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum Revocation {
    Complete,
    Deferred,
    Uncertain,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RunFailure {
    Recorded,
    Deferred,
    Uncertain,
}

impl From<CliError> for RunFailure {
    fn from(_: CliError) -> Self {
        Self::Deferred
    }
}

impl Config {
    fn permitted(&self) -> Output<()> {
        let file = secure_artifact(&self.allowlist, false)?;
        let bytes = read_limited(file, MAX_CONFIG).map_err(|_| invalid_recipe())?;
        if hex::encode(Sha256::digest(&bytes[..])) != self.allowlist_sha256 {
            return Err(invalid_recipe());
        }
        let allowlist: Allowlist = serde_json::from_slice(&bytes).map_err(|_| invalid_recipe())?;
        if allowlist.version != 1 || !allowlist.providers.contains(&self.provider) {
            return Err(invalid_recipe());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Access {
    #[serde(deserialize_with = "zeroizing_text")]
    value: Zeroizing<String>,
    expires_at: i64,
}

fn zeroizing_text<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Zeroizing<String>, D::Error> {
    String::deserialize(input).map(Zeroizing::new)
}

fn cutoff(time: i64, authority: i64) -> Output<i64> {
    let cutoff = authority.min(time.saturating_add(MAX_LIFETIME));
    if cutoff <= time.saturating_add(MIN_LIFETIME) {
        return Err(unavailable());
    }
    Ok(cutoff)
}

fn resolve(bytes: &[u8], time: i64, cutoff: i64) -> Output<Access> {
    let access: Access = serde_json::from_slice(bytes).map_err(|_| unavailable())?;
    if access.value.is_empty()
        || access.value.contains(char::from(0))
        || access.expires_at <= time.saturating_add(MIN_LIFETIME)
        || access.expires_at > cutoff
    {
        return Err(unavailable());
    }
    Ok(access)
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Issue,
    Revoke,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Revoke => "revoke",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    operation: String,
    action: Action,
    pending: bool,
}

struct Owner {
    token: String,
    path: PathBuf,
    guard: File,
}

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

struct Account {
    directory: PathBuf,
    key: String,
}

impl Account {
    fn configured(config: &Config) -> Output<Self> {
        let account = Self {
            directory: config.state_directory.clone(),
            key: hex::encode(Sha256::digest(format!(
                "{}\n{}",
                config.provider, config.account
            ))),
        };
        account.check_directory()?;
        Ok(account)
    }

    fn check_directory(&self) -> Output<()> {
        let path = &self.directory;
        let canonical = path.canonicalize().map_err(|_| unavailable())?;
        let cwd = env::current_dir().map_err(|_| unavailable())?;
        if !path.is_absolute()
            || *path != canonical
            || (cwd != Path::new("/") && path.starts_with(cwd))
        {
            return Err(unavailable());
        }
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        for ancestor in path.ancestors() {
            let metadata = fs::symlink_metadata(ancestor).map_err(|_| unavailable())?;
            let sticky_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
            if !metadata.is_dir()
                || ![0, uid].contains(&metadata.uid())
                || (metadata.mode() & 0o022 != 0 && !sticky_root)
                || (ancestor == path && (metadata.uid() != uid || metadata.mode() & 0o077 != 0))
            {
                return Err(unavailable());
            }
        }
        Ok(())
    }

    fn check_reconciled(&self) -> Output<()> {
        self.check_directory()?;
        let prefix = format!("{}-", self.key);
        let entries = fs::read_dir(&self.directory).map_err(|_| unavailable())?;
        for entry in entries {
            let entry = entry.map_err(|_| unavailable())?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".revoke"))
                && !self.marker_has_live_owner(&entry.path())?
            {
                return Err(failure(
                    "delegated revocation requires reconciliation before restart",
                ));
            }
        }
        Ok(())
    }

    fn owner_path(&self, token: &str) -> PathBuf {
        self.directory.join(format!("{}-{token}.owner", self.key))
    }

    fn marker_has_live_owner(&self, path: &Path) -> Output<bool> {
        let open = |path: &Path| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
        };
        let marker = match open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(_) => return Err(unavailable()),
        };
        private_file(&marker)?;
        let bytes = read_limited(marker, MAX_CONFIG).map_err(|_| unavailable())?;
        let text = std::str::from_utf8(&bytes).map_err(|_| unavailable())?;
        let Some((_, token)) = text.split_once('\n') else {
            return Ok(false);
        };
        if token.len() != 64
            || !token
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Ok(false);
        }
        let lock = match open(&self.owner_path(token)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(unavailable()),
        };
        private_file(&lock)?;
        match lock.try_lock_shared() {
            Ok(()) => Ok(false),
            Err(std::fs::TryLockError::WouldBlock) => Ok(true),
            Err(std::fs::TryLockError::Error(_)) => Err(unavailable()),
        }
    }

    fn record_revocation(&self, operation: &str, owner: Option<&Owner>) -> Output<(PathBuf, bool)> {
        self.check_directory()?;
        validate_id(operation).map_err(|_| unavailable())?;
        let id = hex::encode(Sha256::digest(operation));
        let path = self.directory.join(format!("{}-{id}.revoke", self.key));
        let mut temporary =
            tempfile::NamedTempFile::new_in(&self.directory).map_err(|_| unavailable())?;
        temporary
            .write_all(operation.as_bytes())
            .map_err(|_| unavailable())?;
        if let Some(owner) = owner {
            write!(temporary, "\n{}", owner.token).map_err(|_| unavailable())?;
        }
        temporary.as_file().sync_all().map_err(|_| unavailable())?;
        let created = match temporary.persist_noclobber(&path) {
            Ok(_) => true,
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&path)
                    .map_err(|_| unavailable())?;
                private_file(&file)?;
                let bytes = read_limited(file, MAX_CONFIG).map_err(|_| unavailable())?;
                if bytes.split(|byte| *byte == b'\n').next() != Some(operation.as_bytes()) {
                    return Err(unavailable());
                }
                false
            }
            Err(_) => return Err(unavailable()),
        };
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| unavailable())?;
        Ok((path, created))
    }

    fn finish_revocation(&self, marker: &Path) -> Output<()> {
        self.check_directory()?;
        match fs::remove_file(marker) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(_) => return Err(unavailable()),
        }
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| unavailable())
    }

    #[cfg(test)]
    fn apply<T>(
        &self,
        operation: &str,
        action: Action,
        execute: impl FnOnce() -> Output<T>,
    ) -> Output<T> {
        self.run(operation, action, || {
            execute().map_err(|_| RunFailure::Uncertain)
        })
        .map_err(|_| unavailable())
    }

    fn run<T>(
        &self,
        operation: &str,
        action: Action,
        execute: impl FnOnce() -> std::result::Result<T, RunFailure>,
    ) -> std::result::Result<T, RunFailure> {
        self.check_directory()?;
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join(format!("{}.lock", self.key)))
            .map_err(|_| unavailable())?;
        private_file(&guard)?;
        let lock_until = Instant::now() + Duration::from_millis(250);
        loop {
            match guard.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock)
                    if action == Action::Issue && Instant::now() < lock_until =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return Err(RunFailure::Deferred),
            }
        }
        let record_path = self.directory.join(format!("{}.json", self.key));
        let previous = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&record_path)
        {
            Ok(file) => {
                private_file(&file)?;
                let data = read_limited(file, MAX_CONFIG).map_err(|_| unavailable())?;
                let last: Record = serde_json::from_slice(&data).map_err(|_| unavailable())?;
                if last.pending {
                    return Err(RunFailure::Deferred);
                }
                if last.operation == operation && (last.action == action || action == Action::Issue)
                {
                    return Err(RunFailure::Recorded);
                }
                Some(last)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(RunFailure::Deferred),
        };
        let mut record = Record {
            operation: operation.to_owned(),
            action,
            pending: true,
        };
        self.write_record(&record_path, &record)?;
        match execute() {
            Ok(result) => {
                record.pending = false;
                self.write_record(&record_path, &record)
                    .map_err(|_| RunFailure::Uncertain)?;
                Ok(result)
            }
            Err(RunFailure::Deferred) => {
                if let Some(previous) = previous {
                    self.write_record(&record_path, &previous)?;
                } else {
                    fs::remove_file(&record_path)
                        .and_then(|()| File::open(&self.directory)?.sync_all())
                        .map_err(|_| unavailable())?;
                }
                Err(RunFailure::Deferred)
            }
            Err(error) => Err(error),
        }
    }

    fn write_record(&self, path: &Path, record: &Record) -> Output<()> {
        let mut temporary =
            tempfile::NamedTempFile::new_in(&self.directory).map_err(|_| unavailable())?;
        serde_json::to_writer(&mut temporary, record).map_err(|_| unavailable())?;
        temporary.as_file().sync_all().map_err(|_| unavailable())?;
        temporary.persist(path).map_err(|_| unavailable())?;
        File::open(&self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| unavailable())
    }
}

fn private_file(file: &File) -> Output<()> {
    let metadata = file.metadata().map_err(|_| unavailable())?;
    // SAFETY: geteuid has no preconditions.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn fixture() -> (tempfile::TempDir, Account) {
        let root = tempfile::Builder::new()
            .permissions(
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .tempdir_in("/tmp")
            .unwrap();
        let directory = root.path().canonicalize().unwrap();
        let account = Account {
            directory,
            key: "fixture".into(),
        };
        (root, account)
    }

    fn revoke_fixture(program: &str, root: &Path, account: Account) -> Helper {
        let config = serde_json::from_value(json!({
            "consent":true,"provider":"fixture","account":"fixture",
            "allowlist":root.join("unused"),"allowlist_sha256":"unused",
            "state_directory":root,"argv_sha256":"unused","sha256":"unused",
        }))
        .unwrap();
        let command = serde_json::from_value(json!({
            "argv":[program],
            "sha256":hex::encode(Sha256::digest(fs::read(program).unwrap())),
            "timeout_seconds":30,
        }))
        .unwrap();
        Helper {
            config,
            command,
            journal: account,
            owner: None,
            revocation_retries: RefCell::default(),
        }
    }

    fn prune_fixture(
        helper: Helper,
        target: &Target<'_>,
        time: i64,
    ) -> (BTreeMap<String, Recipe>, HashMap<String, Issued>) {
        let binding = SecretBinding {
            deployment: target.deployment.clone(),
            ticket: "fixture".into(),
            worker: target.key.clone(),
            lease_generation: "a".repeat(64),
            reference: "fixture".into(),
            manager: target.key.clone(),
            checkout_generation: "b".repeat(64),
            request_id: "fixture-revoke".into(),
            expires_at: time + 60,
            recipient: None,
        };
        let event = target.sign(&binding, "").unwrap();
        let recipes = BTreeMap::from([(
            "fixture".into(),
            Recipe {
                version: "test".into(),
                recipients: BTreeSet::new(),
                provider: Provider::Delegated(Box::new(helper)),
                revoke: None,
                idempotent: false,
                preemptive: false,
                scoped_recipient: true,
            },
        )]);
        let issued = HashMap::from([(
            "fixture-revoke".into(),
            Issued {
                frame: SecretFrame::Request { binding, event },
                expires_at: time,
                revoke_handle: Some(Zeroizing::new("fixture-operation".into())),
                operation: "fixture-operation".into(),
            },
        )]);
        (recipes, issued)
    }

    #[test]
    fn confirmed_revocation_retries_marker_cleanup_without_relaunching() {
        if rerun_as_unprivileged() {
            return;
        }
        let (_root, account) = fixture();
        let root = account.directory.clone();
        let mut helper = revoke_fixture("/usr/bin/true", &root, account);
        let mut events = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let report = |status: &str, stage: &str| events.push((status.to_owned(), stage.to_owned()));
        let mut report = report;
        let cleanup_failed = |_: &Path| Err(unavailable());
        assert!(
            helper.revoke_with("cleanup-op", deadline, &mut report, cleanup_failed)
                == Revocation::Deferred
        );
        helper
            .journal
            .apply("later-op", Action::Issue, || Ok(()))
            .unwrap();
        helper.command.argv[0] = "/absent-command".into();
        assert!(
            helper.revoke_with("cleanup-op", deadline, &mut report, cleanup_failed)
                == Revocation::Deferred
        );
        assert!(
            helper.revoke_with("cleanup-op", deadline, &mut report, |marker| helper
                .journal
                .finish_revocation(marker))
                == Revocation::Complete
        );
        assert_eq!(
            events,
            [
                ("revoke_journal_unavailable".into(), "remove_marker".into()),
                ("revoke_journal_recovered".into(), "remove_marker".into()),
            ]
        );
        helper.check_reconciled().unwrap();
    }

    #[test]
    fn identical_journal_audit_retries_coalesce_until_recovery() {
        if rerun_as_unprivileged() {
            return;
        }
        const CHILD: &str = "TIX_TEST_REVOCATION_AUDIT_CHILD";
        if env::var_os(CHILD).is_some() {
            let (_fixture, account) = fixture();
            let root = account.directory.clone();
            let helper = revoke_fixture("/usr/bin/true", &root, account);
            let operation = "audit-operation";
            let id = hex::encode(Sha256::digest(operation));
            let marker = root.join(format!("fixture-{id}.revoke"));
            fs::create_dir(&marker).unwrap();
            assert!(helper.revoke(operation, "fixture") == Revocation::Deferred);
            assert!(helper.revoke(operation, "fixture") == Revocation::Deferred);
            let other = "other-operation";
            let other_id = hex::encode(Sha256::digest(other));
            fs::create_dir(root.join(format!("fixture-{other_id}.revoke"))).unwrap();
            assert!(helper.revoke(other, "fixture") == Revocation::Deferred);
            fs::remove_dir(&marker).unwrap();
            assert!(helper.revoke(operation, "fixture") == Revocation::Complete);
            fs::create_dir(&marker).unwrap();
            assert!(helper.revoke(operation, "fixture") == Revocation::Deferred);
            return;
        }
        let child = Command::new(env::current_exe().unwrap())
            .args(["--exact", "secrets_runtime::manager::delegated::tests::identical_journal_audit_retries_coalesce_until_recovery", "--nocapture"])
            .env(CHILD, "1").output().unwrap();
        assert!(child.status.success());
        let stderr = String::from_utf8(child.stderr).unwrap();
        let audit: Vec<_> = stderr
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .map(|line| json!([line["outcome"], line["request_id"], line["journal_stage"]]))
            .collect();
        assert_eq!(
            audit,
            [
                json!([
                    "revoke_journal_unavailable",
                    "audit-operation",
                    "record_marker"
                ]),
                json!([
                    "revoke_journal_unavailable",
                    "other-operation",
                    "record_marker"
                ]),
                json!([
                    "revoke_journal_recovered",
                    "audit-operation",
                    "record_marker"
                ]),
                json!([
                    "revoke_journal_unavailable",
                    "audit-operation",
                    "record_marker"
                ]),
            ]
        );
    }

    #[test]
    fn issuance_waits_for_a_brief_peer_lock_and_reports_long_contention_as_deferred() {
        let (_root, account) = fixture();
        let lock = || {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(account.directory.join("fixture.lock"))
                .unwrap();
            file.try_lock().unwrap();
            file
        };
        let guard = lock();
        assert_eq!(
            account.run::<()>("blocked", Action::Issue, || panic!(
                "helper launched while account locked"
            )),
            Err(RunFailure::Deferred)
        );
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(75));
            drop(guard);
        });
        account.run("fresh", Action::Issue, || Ok(())).unwrap();
        release.join().unwrap();
    }

    #[test]
    fn shutdown_late_launch_gets_a_full_helper_timeout() {
        if rerun_as_unprivileged() {
            return;
        }
        let (_root, account) = fixture();
        let root = account.directory.clone();
        let program = Path::new("/bin/sleep").canonicalize().unwrap();
        let mut helper = revoke_fixture(program.to_str().unwrap(), &root, account);
        helper.command.argv.push("1".into());
        let credentials = Credentials::Nostr(Zeroizing::new("02".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "fixture", &credentials).unwrap();
        let (recipes, issued) = prune_fixture(helper, &target, now().unwrap());
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("fixture.lock"))
            .unwrap();
        guard.try_lock().unwrap();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            drop(guard);
        });
        revoke_on_shutdown(
            &recipes,
            &issued,
            Instant::now() + Duration::from_millis(750),
        );
        release.join().unwrap();
        assert!(!fs::read_dir(&root).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|ext| ext == "revoke")
        }));
    }

    #[test]
    fn shutdown_retries_after_peer_releases_account_lock() {
        if rerun_as_unprivileged() {
            return;
        }
        let (_root, account) = fixture();
        let root = account.directory.clone();
        let helper = revoke_fixture("/usr/bin/true", &root, account);
        let credentials = Credentials::Nostr(Zeroizing::new("02".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "fixture", &credentials).unwrap();
        let (recipes, issued) = prune_fixture(helper, &target, now().unwrap());
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("fixture.lock"))
            .unwrap();
        guard.try_lock().unwrap();
        revoke_on_shutdown(
            &recipes,
            &issued,
            Instant::now() + Duration::from_millis(10),
        );
        assert!(fs::read_dir(&root).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|ext| ext == "revoke")
        }));
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            drop(guard);
        });
        revoke_on_shutdown(&recipes, &issued, Instant::now() + Duration::from_secs(2));
        release.join().unwrap();
        assert!(!fs::read_dir(&root).unwrap().any(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_some_and(|ext| ext == "revoke")
        }));
    }

    #[test]
    fn account_allows_peer_with_live_supervisor_marker() {
        let (_root, account) = fixture();
        let token = "b".repeat(64);
        let owner = account.directory.join(format!("fixture-{token}.owner"));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(owner)
            .unwrap();
        lock.try_lock().unwrap();
        let marker = account.directory.join("fixture-peer.revoke");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&marker)
            .unwrap()
            .write_all(format!("peer-operation\n{token}").as_bytes())
            .unwrap();
        account.check_reconciled().unwrap();
        drop(lock);
        assert!(account.check_reconciled().is_err());
    }

    #[test]
    fn successful_issue_survives_supervisor_exit() {
        if rerun_as_unprivileged() {
            return;
        }
        let (_root, account) = fixture();
        if let Some(path) = env::var_os("TIX_TEST_DELEGATED_ISSUE_EXIT") {
            let root = PathBuf::from(path);
            let mut helper = revoke_fixture(
                "/usr/bin/printf",
                &root,
                Account {
                    directory: root.clone(),
                    key: "fixture".into(),
                },
            );
            let expiry = now().unwrap() + 20;
            let argv = [
                "/usr/bin/printf",
                "%s",
                &json!({"value":"synthetic","expires_at":expiry}).to_string(),
            ];
            helper.command = serde_json::from_value(json!({
                "argv":argv,"sha256":hex::encode(Sha256::digest(fs::read(argv[0]).unwrap())),
                "timeout_seconds":30,
            }))
            .unwrap();
            helper.config.allowlist = root.join("allowed.json");
            let data = br#"{"version":1,"providers":["fixture"]}"#;
            helper.config.allowlist_sha256 = hex::encode(Sha256::digest(data));
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&helper.config.allowlist)
                .unwrap()
                .write_all(data)
                .unwrap();
            assert!(helper.issue("issued-before-exit", expiry).is_ok());
            std::process::exit(43);
        }
        let status = Command::new(env::current_exe().unwrap())
            .args(["--exact","secrets_runtime::manager::delegated::tests::successful_issue_survives_supervisor_exit"])
            .env("TIX_TEST_DELEGATED_ISSUE_EXIT", &account.directory).status().unwrap();
        assert_eq!(status.code(), Some(43));
        assert!(account.check_reconciled().is_err());
        let root = account.directory.clone();
        let helper = revoke_fixture("/usr/bin/true", &root, account);
        assert!(helper.revoke("issued-before-exit", "fixture") == Revocation::Complete);
        helper.check_reconciled().unwrap();
    }

    #[test]
    fn deferred_revocation_retains_claim_loss_until_pending_and_contention_clear() {
        if rerun_as_unprivileged() {
            return;
        }
        use std::{io::BufRead, net::TcpListener};
        let (_root, account) = fixture();
        let root = account.directory.clone();
        let lock = root.join("fixture.lock");
        let record = root.join("fixture.json");
        let helper = revoke_fixture("/usr/bin/true", &root, account);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let denied = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = io::BufReader::new(&stream);
            let mut length = 0;
            loop {
                let mut line = String::new();
                assert!(request.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            request.read_exact(&mut vec![0; length]).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .unwrap();
        });
        let credentials = Credentials::Nostr(Zeroizing::new("02".repeat(32)));
        let target = Target::new(&origin, "fixture", &credentials).unwrap();
        let time = now().unwrap();
        let (recipes, mut issued) = prune_fixture(helper, &target, time + 60);
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock)
            .unwrap();
        guard.try_lock().unwrap();
        prune(&target, &recipes, &mut issued, time);
        denied.join().unwrap();
        assert_eq!(issued.len(), 1);
        assert!(!record.exists());
        let outstanding: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "revoke"))
            .collect();
        assert_eq!(outstanding.len(), 1);
        let restart = Account {
            directory: root.clone(),
            key: "fixture".into(),
        };
        assert!(restart.check_reconciled().is_err());
        assert_eq!(
            fs::read_to_string(&outstanding[0]).unwrap(),
            "fixture-operation"
        );

        drop(guard);
        let mut pending = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&record)
            .unwrap();
        pending
            .write_all(br#"{"operation":"interrupted","action":"issue","pending":true}"#)
            .unwrap();
        drop(pending);
        prune(&target, &recipes, &mut issued, time + 1);
        assert_eq!(issued.len(), 1);
        assert!(fs::read_to_string(&record).unwrap().contains("interrupted"));
        fs::remove_file(&record).unwrap();
        prune(&target, &recipes, &mut issued, time + 2);
        assert!(issued.is_empty());
        assert!(!outstanding[0].exists());
        restart.check_reconciled().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(record).unwrap()).unwrap(),
            json!({"operation":"fixture-operation","action":"revoke","pending":false})
        );
    }

    #[test]
    fn failed_spawn_restores_the_prior_account_record() {
        let (_root, account) = fixture();
        let path = account.directory.join("fixture.json");
        let revoke = || {
            account.run::<()>("fixture-operation", Action::Revoke, || {
                assert!(
                    Command::new("/nonexistent/tix-fixture-helper")
                        .spawn()
                        .is_err()
                );
                Err(RunFailure::Deferred)
            })
        };
        assert_eq!(revoke(), Err(RunFailure::Deferred));
        assert!(!path.exists());
        account
            .apply("fixture-operation", Action::Issue, || Ok(()))
            .unwrap();
        let prior = fs::read(&path).unwrap();
        assert_eq!(revoke(), Err(RunFailure::Deferred));
        assert_eq!(fs::read(&path).unwrap(), prior);
        account
            .apply("fixture-operation", Action::Revoke, || Ok(()))
            .unwrap();
    }

    #[test]
    fn failed_launched_revocation_leaves_a_durable_fence() {
        if rerun_as_unprivileged() {
            return;
        }
        let (_root, account) = fixture();
        let root = account.directory.clone();
        let helper = revoke_fixture("/usr/bin/false", &root, account);
        let credentials = Credentials::Nostr(Zeroizing::new("02".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "fixture", &credentials).unwrap();
        let time = now().unwrap();
        let (recipes, mut issued) = prune_fixture(helper, &target, time);
        prune(&target, &recipes, &mut issued, time);
        assert!(issued.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(root.join("fixture.json")).unwrap()).unwrap(),
            json!({"operation":"fixture-operation","action":"revoke","pending":true})
        );
        let restart = Account {
            directory: root,
            key: "fixture".into(),
        };
        assert!(restart.check_reconciled().is_err());
    }

    #[test]
    fn delegated_serializes_each_account_and_rejects_replay_after_revocation() {
        let (_root, account) = fixture();
        let (running, active) = mpsc::channel();
        let (finish, release) = mpsc::channel();
        thread::scope(|scope| {
            let active_account = &account;
            scope.spawn(move || {
                active_account
                    .apply("first", Action::Issue, || {
                        running.send(()).unwrap();
                        release.recv_timeout(Duration::from_secs(3)).unwrap();
                        Ok(())
                    })
                    .unwrap()
            });
            active.recv_timeout(Duration::from_secs(3)).unwrap();
            let different = Account {
                directory: account.directory.clone(),
                key: "different".into(),
            };
            different
                .apply("unrelated", Action::Issue, || Ok(()))
                .unwrap();
            assert!(
                account
                    .apply::<()>("other", Action::Issue, || panic!("overlapping refresh"))
                    .is_err()
            );
            finish.send(()).unwrap();
        });
        assert!(
            account
                .apply::<()>("first", Action::Issue, || panic!("replayed issue"))
                .is_err()
        );
        account.apply("first", Action::Revoke, || Ok(())).unwrap();
        assert!(
            account
                .apply::<()>("first", Action::Revoke, || panic!("replayed revoke"))
                .is_err()
        );
        assert!(
            account
                .apply::<()>("first", Action::Issue, || panic!("revoked issue"))
                .is_err()
        );
        account.apply("next", Action::Issue, || Ok(())).unwrap();
        let record = fs::read_to_string(account.directory.join("fixture.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&record).unwrap(),
            json!({"operation":"next","action":"issue","pending":false})
        );
    }

    #[test]
    fn delegated_recovery_child() {
        let Some(path) = env::var_os("TIX_TEST_DELEGATED_CRASH_PATH") else {
            return;
        };
        let account = Account {
            directory: path.into(),
            key: "fixture".into(),
        };
        account
            .apply::<()>("uncertain", Action::Issue, || std::process::exit(41))
            .unwrap();
    }

    #[test]
    fn delegated_restart_refuses_unresolved_rotation() {
        let (_root, account) = fixture();
        let status = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "secrets_runtime::manager::delegated::tests::delegated_recovery_child",
            ])
            .env("TIX_TEST_DELEGATED_CRASH_PATH", &account.directory)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(41));
        assert!(
            account
                .apply::<()>("uncertain", Action::Issue, || panic!("replayed rotation"))
                .is_err()
        );
        assert!(
            account
                .apply::<()>("different-operation", Action::Issue, || panic!(
                    "unreconciled rotation"
                ))
                .is_err()
        );
        assert_eq!(
            serde_json::from_slice::<Value>(
                &fs::read(account.directory.join("fixture.json")).unwrap()
            )
            .unwrap(),
            json!({"operation":"uncertain","action":"issue","pending":true})
        );
    }

    #[test]
    fn delegated_refuses_skew_and_cannot_return_retained_credentials() {
        assert!(cutoff(100, 102).is_err());
        assert_eq!(cutoff(100, 900).unwrap(), 400);
        assert_eq!(cutoff(100, 140).unwrap(), 140);
        let output = br#"{"value":"synthetic-access","expires_at":130}"#;
        assert!(resolve(output, 127, 130).is_ok());
        assert!(resolve(output, 128, 130).is_err());
        assert!(resolve(output, 100, 129).is_err());
        assert!(
            resolve(
                br#"{"value":"synthetic-access","expires_at":130,"refresh":"synthetic-retained"}"#,
                100,
                130
            )
            .is_err()
        );
        assert!(
            resolve(
                br#"{"env":{"SYNTHETIC":"fixture"},"expires_at":130}"#,
                100,
                130
            )
            .is_err()
        );
    }
}

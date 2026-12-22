//! Trusted delegated credential helpers. The manager journal contains operation
//! metadata only. The helper owns the provider's retained credential and its
//! atomic replacement in the operating-system credential store.
use super::*;
use crate::secrets_runtime::managed::consumer::{Consumer, secure_artifact};
use serde::{Deserializer, Serialize};
use std::fs::{self, File};
use std::os::unix::process::CommandExt;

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

    pub(super) fn issue(&self, operation: &str, deadline: i64) -> Output<ProviderResult> {
        let cutoff = cutoff(now()?, deadline)?;
        let mut command = self.command(operation, Action::Issue)?;
        self.journal.apply(operation, Action::Issue, || {
            let child = command
                .stdout(Stdio::piped())
                .env("TIX_SECRET_EXPIRES_BY", cutoff.to_string())
                .spawn()
                .map_err(|_| unavailable())?;
            let bytes = provider_output(child, Some(cutoff)).map_err(|_| unavailable())?;
            let mut result = resolve(&bytes, now()?, cutoff)?;
            Ok(ProviderResult {
                bundle: Bundle::Value {
                    value: std::mem::take(&mut *result.value),
                },
                expires_at: Some(result.expires_at),
                revoke_handle: Some(operation.to_owned()),
            })
        })
    }

    pub(super) fn revoke(&self, operation: &str) -> Output<()> {
        let mut command = self.command(operation, Action::Revoke)?;
        self.journal.apply(operation, Action::Revoke, || {
            let child = command.spawn().map_err(|_| unavailable())?;
            wait_until(child, provider_deadline(None), true).map_err(|_| unavailable())
        })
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

    fn apply<T>(
        &self,
        operation: &str,
        action: Action,
        execute: impl FnOnce() -> Output<T>,
    ) -> Output<T> {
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
        guard.try_lock().map_err(|_| unavailable())?;
        let record_path = self.directory.join(format!("{}.json", self.key));
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&record_path)
        {
            Ok(file) => {
                private_file(&file)?;
                let data = read_limited(file, MAX_CONFIG).map_err(|_| unavailable())?;
                let last: Record = serde_json::from_slice(&data).map_err(|_| unavailable())?;
                if last.pending
                    || (last.operation == operation
                        && (last.action == action || action == Action::Issue))
                {
                    return Err(unavailable());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(unavailable()),
        }
        let mut record = Record {
            operation: operation.to_owned(),
            action,
            pending: true,
        };
        self.write_record(&record_path, &record)?;
        let result = execute()?;
        record.pending = false;
        self.write_record(&record_path, &record)?;
        Ok(result)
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

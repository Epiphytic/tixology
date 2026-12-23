//! Local attribution only. No entry in this registry grants access.
use super::*;
use sha2::{Digest, Sha256};
use std::os::unix::fs::OpenOptionsExt;

type Outcome<T> = std::result::Result<T, CliError>;

#[derive(Subcommand)]
pub(crate) enum Operation {
    /// Register a new agent and its first public credential
    Create {
        #[command(subcommand)]
        credential: Credential,
    },
    /// Add a public credential to an existing agent
    Bind {
        id: String,
        generation: u64,
        #[command(subcommand)]
        credential: Credential,
    },
    /// Retire one binding and keep the agent
    Unbind {
        id: String,
        generation: u64,
        #[command(subcommand)]
        credential: Credential,
    },
    /// Stop local use of the agent and retain its binding history
    Retire { id: String, generation: u64 },
    /// Show all local agents for this origin and project
    List,
}

#[derive(Subcommand, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Credential {
    /// Canonical lowercase hex Nostr public key
    Nostr { public_key: String },
    /// Exact issuer and subject from the identity provider
    Oidc { issuer: String, subject: String },
}

impl Credential {
    fn validate(&self) -> Outcome<()> {
        match self {
            Self::Nostr { public_key } => {
                nostr_public_key(public_key).map_err(input_error)?;
                if public_key != &public_key.to_ascii_lowercase() {
                    return Err(input_error("use lowercase Nostr hex"));
                }
            }
            Self::Oidc { issuer, subject } if issuer.is_empty() || subject.is_empty() => {
                return Err(input_error("OIDC issuer and subject must be nonempty"));
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    id: String,
    generation: u64,
    bindings: Vec<Binding>,
    retired_at: Option<i64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    generation: u64,
    activated_at: i64,
    retired_at: Option<i64>,
    retired_generation: Option<u64>,
    credential: Credential,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    version: u32,
    scope: String,
    agents: Vec<Agent>,
}

impl Registry {
    fn validate(&self, target: &Target) -> Outcome<()> {
        use std::collections::HashSet;
        if self.version != 1 || self.scope != target.url.as_str() {
            return Err(input_error("wrong agent registry scope"));
        }
        let mut ids = HashSet::new();
        let mut credentials = HashSet::new();
        for agent in &self.agents {
            if agent.id.len() != 64
                || !agent.id.bytes().all(|b| b.is_ascii_hexdigit())
                || !ids.insert(&agent.id)
                || agent.bindings.is_empty()
            {
                return Err(input_error("invalid agent record"));
            }
            let mut events = HashSet::new();
            if agent.retired_at.is_some() {
                events.insert(agent.generation);
            }
            for binding in &agent.bindings {
                binding.credential.validate()?;
                if !events.insert(binding.generation)
                    || binding.generation == 0
                    || binding.generation > agent.generation
                    || !credentials.insert(&binding.credential)
                {
                    return Err(input_error(
                        "credential already bound or invalid binding generation",
                    ));
                }
                match (binding.retired_generation, binding.retired_at) {
                    (None, None) if agent.retired_at.is_none() => {}
                    (Some(g), Some(at))
                        if g == agent.generation
                            && agent.retired_at == Some(at)
                            && g > binding.generation => {}
                    (Some(g), Some(_))
                        if g > binding.generation && g <= agent.generation && events.insert(g) => {}
                    _ => return Err(input_error("invalid binding retirement")),
                }
            }
            if events.len() as u64 != agent.generation {
                return Err(input_error("missing agent generation"));
            }
        }
        Ok(())
    }

    fn current(&mut self, id: &str, generation: u64) -> Outcome<&mut Agent> {
        self.agents
            .iter_mut()
            .find(|a| a.id == id && a.generation == generation && a.retired_at.is_none())
            .ok_or_else(|| input_error("unknown, retired or stale agent identity"))
    }

    fn update(&mut self, op: Operation) -> Outcome<Value> {
        let record = match op {
            Operation::List => return serde_json::to_value(&self.agents).map_err(failure),
            Operation::Create { credential } => {
                self.agents.push(Agent {
                    id: random()?,
                    generation: 1,
                    bindings: vec![Binding {
                        generation: 1,
                        activated_at: now(),
                        retired_at: None,
                        retired_generation: None,
                        credential,
                    }],
                    retired_at: None,
                });
                self.agents.last().unwrap()
            }
            Operation::Bind {
                id,
                generation,
                credential,
            } => {
                let agent = self.current(&id, generation)?;
                agent.generation += 1;
                agent.bindings.push(Binding {
                    generation: agent.generation,
                    activated_at: now(),
                    retired_at: None,
                    retired_generation: None,
                    credential,
                });
                agent
            }
            Operation::Unbind {
                id,
                generation,
                credential,
            } => {
                let agent = self.current(&id, generation)?;
                let binding = agent
                    .bindings
                    .iter_mut()
                    .find(|b| b.credential == credential && b.retired_at.is_none())
                    .ok_or_else(|| input_error("no active binding for that credential"))?;
                agent.generation += 1;
                binding.retired_at = Some(now());
                binding.retired_generation = Some(agent.generation);
                agent
            }
            Operation::Retire { id, generation } => {
                let agent = self.current(&id, generation)?;
                agent.generation += 1;
                agent.retired_at = Some(now());
                for binding in agent.bindings.iter_mut().filter(|b| b.retired_at.is_none()) {
                    binding.retired_at = agent.retired_at;
                    binding.retired_generation = Some(agent.generation);
                }
                agent
            }
        };
        serde_json::to_value(record).map_err(failure)
    }
}

fn path(target: &Target) -> Outcome<PathBuf> {
    let digest = hex::encode(Sha256::digest(target.url.as_str().as_bytes()));
    Ok(lifecycle::inventory_path()
        .ok_or_else(|| input_error("agent registry requires a state directory"))?
        .with_file_name(format!("agents-{digest}.json")))
}

fn lock(path: &Path) -> Outcome<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.with_extension("lock"))
        .map_err(failure)?;
    crate::recovery_budget::lock_file(
        &file,
        Duration::from_millis(500),
        "inventory",
        "agent registry is busy",
    )?;
    Ok(file)
}

fn read(path: &Path, target: &Target) -> Outcome<Registry> {
    let bytes = fs::read(path).map_err(failure)?;
    let registry: Registry = serde_json::from_slice(&bytes).map_err(failure)?;
    registry.validate(target)?;
    Ok(registry)
}

fn agent_lock(path: &Path, id: &str) -> Outcome<fs::File> {
    let digest = hex::encode(Sha256::digest(id.as_bytes()));
    lock(&path.with_file_name(format!("binding-{digest}")))
}

// Called with the inventory lock during deletion. A concurrent registry
// publication must take that lock before it can activate a Nostr key.
pub(crate) fn protects(origin: &str, project: &str, key: &str) -> Outcome<bool> {
    if origin.is_empty() || project.is_empty() {
        return Ok(false);
    }
    let target = Target::new(Some(origin), Some(project))?;
    let path = path(&target)?;
    if !path.try_exists().map_err(failure)? {
        return Ok(false);
    }
    Ok(read(&path, &target)?
        .agents
        .iter()
        .any(|agent| agent.active_key(key)))
}

impl Agent {
    fn active_key(&self, key: &str) -> bool {
        self.retired_at.is_none() && self.bindings.iter().any(|b| {
            b.retired_at.is_none()
                && matches!(&b.credential, Credential::Nostr { public_key } if public_key == key)
        })
    }
}

pub(crate) fn apply(target: &Target, op: Operation) -> Outcome<Value> {
    let path = path(target)?;
    let dir = path.parent().unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)
        .map_err(failure)?;
    // Lock order is agent, inventory, registry. A broker holds only its
    // own agent lock during a request. Readers see atomic file replacements.
    let _agent = match &op {
        Operation::Bind { id, .. }
        | Operation::Unbind { id, .. }
        | Operation::Retire { id, .. } => Some(agent_lock(&path, id)?),
        _ => None,
    };
    let _inventory = match &op {
        Operation::Create {
            credential: Credential::Nostr { .. },
        }
        | Operation::Bind {
            credential: Credential::Nostr { .. },
            ..
        } => Some(lock(
            &lifecycle::inventory_path().ok_or_else(|| input_error("missing inventory path"))?,
        )?),
        _ => None,
    };
    let _lock = lock(&path)?;
    let mut registry = if path.try_exists().map_err(failure)? {
        read(&path, target)?
    } else {
        Registry {
            version: 1,
            scope: target.url.to_string(),
            agents: vec![],
        }
    };
    let modifying = !matches!(op, Operation::List);
    let output = registry.update(op)?;
    if modifying {
        registry.validate(target)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(failure)?;
        serde_json::to_writer(&mut tmp, &registry).map_err(failure)?;
        tmp.as_file().sync_all().map_err(failure)?;
        tmp.persist(&path).map_err(failure)?;
        fs::File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(failure)?;
    }
    Ok(output)
}

#[derive(clap::Args)]
pub(crate) struct Daemon {
    pub(super) id: String,
    pub(super) generation: u64,
    /// Fail if macOS Keychain access requires user interaction
    #[arg(long)]
    pub(crate) no_prompt: bool,
    /// Number of launches. Omit to continue until shutdown or failure.
    #[arg(long,value_parser=clap::value_parser!(u32).range(1..))]
    pub(super) count: Option<u32>,
    #[arg(long, default_value_t = 1000, value_parser=clap::value_parser!(u64).range(0..=86400000))]
    pub(super) interval_ms: u64,
    /// Permit another launch after worker exit 75 (temporary failure)
    #[arg(long)]
    pub(super) restart_on_tempfail: bool,
    #[arg(last = true, required = true)]
    pub(super) command: Vec<OsString>,
}

impl Daemon {
    // Hold the agent lock through spawn or a signing decision so retirement
    // cannot race the final check. Do not hold it while waiting for a worker.
    pub(super) fn check(&self, target: &Target, key: &str) -> Outcome<fs::File> {
        let guard = agent_lock(&path(target)?, &self.id)?;
        self.poll(target, key)?;
        Ok(guard)
    }

    pub(super) fn poll(&self, target: &Target, key: &str) -> Outcome<()> {
        if SignalHandler::interrupted() {
            return Err(input_error("daemon interrupted"));
        }
        let path = path(target)?;

        let mut registry = read(&path, target)?;
        let agent = registry.current(&self.id, self.generation)?;
        if !agent.active_key(key) {
            return Err(input_error("agent does not match the selected Nostr key"));
        }
        Ok(())
    }

    pub(crate) fn run(&self, launch: Launch<'_>, credentials: &Credentials) -> Outcome<()> {
        let _signals = SignalHandler::install()?;
        let key = credentials.public_key().map_err(input_error)?;
        if !Path::new(&self.command[0]).is_absolute() {
            return Err(input_error("daemon requires an absolute executable path"));
        }
        self.poll(&launch.target, &key)?;
        let exclusive = path(&launch.target)?.with_file_name(format!("daemon-{}.json", self.id));
        let _exclusive = lock(&exclusive)?;
        let mut remaining = self.count;
        loop {
            self.poll(&launch.target, &key)?;
            let outcome = run_broker(
                &self.command,
                launch.clone(),
                credentials,
                false,
                Some(self),
            );
            if let Some(n) = &mut remaining {
                *n -= 1;
                if *n == 0 {
                    return outcome;
                }
            }
            if !self.restart_on_tempfail || !matches!(outcome, Err((75, _))) {
                outcome?;
            }

            let start = Instant::now();
            let interval = Duration::from_millis(self.interval_ms);
            while let Some(left) = interval.checked_sub(start.elapsed()) {
                self.poll(&launch.target, &key)?;
                thread::sleep(left.min(Duration::from_millis(100)));
            }
        }
    }
}

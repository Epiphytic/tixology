use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use clap::{ArgGroup, Args, Subcommand};

#[path = "scoped_init.rs"]
mod scoped_init;

use crate::{
    CliError, Command, Credentials, Options, canonical_origin, failure, input_error, keystore,
    setup::{self, SetupArgs, config::Config},
    validate_id, workflow_catalog,
};

const DEFAULT_ORIGIN: &str = "http://127.0.0.1:8787";
fn project_name(host: &str, directory: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut parts = directory
        .iter()
        .rev()
        .filter_map(|s| s.to_str())
        .filter(|s| *s != "/")
        .take(2)
        .collect::<Vec<_>>();
    parts.push(host.trim());
    parts.reverse();
    let raw = parts.join("-");
    let mut id = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>();
    if id.len() > 128 {
        let digest = hex::encode(Sha256::digest(raw.as_bytes()));
        id.truncate(111);
        id.push('-');
        id.push_str(&digest[..16]);
    }
    id
}

fn default_project() -> Result<String, CliError> {
    project_at(&env::current_dir().map_err(failure)?)
}

fn project_at(directory: &Path) -> Result<String, CliError> {
    let host = std::process::Command::new("/usr/bin/uname")
        .arg("-n")
        .output()
        .map_err(failure)?;
    if !host.status.success() {
        return Err(input_error("could not determine hostname; pass --project"));
    }
    Ok(project_name(
        std::str::from_utf8(&host.stdout).map_err(input_error)?,
        directory,
    ))
}
const AUTH_ENV: [&str; 3] = [
    "TIXOLOGY_SECRET_KEY",
    "TIXOLOGY_ACCESS_TOKEN",
    "TIXOLOGY_DPOP_SECRET_KEY",
];

#[derive(Args)]
#[command(group(ArgGroup::new("destination").args(["global", "repo", "worktree"])))]
#[command(group(ArgGroup::new("worktree_scope").args(["full", "task", "phase"]).conflicts_with_all(["global", "repo"])))]
pub(crate) struct InitArgs {
    /// Remember the active deployment authority for enrolling repositories
    #[arg(long)]
    global: bool,
    /// Enroll this Git repository with a dedicated project maintainer key
    #[arg(long)]
    repo: bool,
    /// Enroll this linked Git worktree from outside any signing session
    #[arg(long, requires = "worktree_scope")]
    worktree: bool,
    /// Give this worktree the repository maintainer's project permissions
    #[arg(long, requires = "worktree")]
    full: bool,
    /// Limit this worktree to the named task subtree
    #[arg(long, requires = "worktree")]
    task: Option<String>,
    /// Delegate the named phase subtree to this worktree
    #[arg(long, requires = "worktree")]
    phase: Option<String>,
    #[command(subcommand)]
    mode: Option<Mode>,
}

impl InitArgs {
    pub(crate) fn enrolls_worktree(&self) -> bool {
        self.worktree
    }
}

#[derive(Subcommand)]
enum Mode {
    /// Create or reuse a signing identity and configure the local client (default)
    Local,
    /// Configure and deploy a named Cloudflare site from a source checkout
    Deploy {
        /// Path to a Tixology source checkout
        #[arg(long)]
        repo: Option<PathBuf>,
        #[command(flatten)]
        setup: SetupArgs,
    },
}

pub(crate) fn client_path() -> Option<PathBuf> {
    env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|home| home.join(".config"))
        })
        .map(|base| base.join("tixology/client.env"))
}

pub(crate) fn has_env_credentials() -> bool {
    AUTH_ENV.iter().any(|name| env::var_os(name).is_some())
}

fn open_config(path: &Path) -> Result<Config, CliError> {
    Config::open(path)
        .map_err(|(code, error)| (code, format!("{}: {error}", path.display()).into()))
}

pub(crate) fn trace_target() -> Result<(Option<String>, Option<String>), CliError> {
    let Some(path) = client_path() else {
        return Ok((None, None));
    };
    let config = open_config(&path)?;
    Ok((
        config.get("ORIGIN").map(str::to_owned),
        config.get("PROJECT").map(str::to_owned),
    ))
}

pub(crate) fn apply_defaults(options: &mut Options) -> Result<(), CliError> {
    let load_target = !matches!(options.command, Command::Pubkey | Command::Whoami)
        && (options.origin.is_none() || options.project.is_none());
    let load_profile = options.profile.is_none() && !has_env_credentials();
    if !load_target && !load_profile {
        return Ok(());
    }
    let Some(path) = client_path() else {
        return Ok(());
    };
    let config = open_config(&path)?;
    if options.origin.is_none() {
        options.origin = config.get("ORIGIN").map(str::to_owned);
    }
    if options.project.is_none() {
        options.project = config.get("PROJECT").map(str::to_owned);
    }
    if load_profile {
        options.profile = config.get("PROFILE").map(str::to_owned);
    }
    Ok(())
}

pub(crate) fn run(args: &InitArgs, options: &Options) -> Result<(), CliError> {
    if args.global || args.repo || args.worktree {
        if args.mode.is_some() {
            return Err(input_error("choose an initialization scope or subcommand"));
        }
        return scoped_init::run(args, options);
    }
    if let Some(Mode::Deploy { repo, setup }) = &args.mode {
        if options.profile.is_some() {
            return Err(input_error(
                "deployment setup manages its own signing profiles",
            ));
        }
        return setup::run_from(setup.clone(), options.site.clone(), repo.as_deref());
    }
    if options.site.is_some() {
        return Err(input_error("use tix init deploy for named sites"));
    }

    let path =
        client_path().ok_or_else(|| input_error("set HOME or an absolute XDG_CONFIG_HOME"))?;
    let parent = path.parent().expect("client path has a directory");
    fs::create_dir_all(parent).map_err(failure)?;
    let lock = setup::config::lock(&path)?;
    let mut config = open_config(&path)?;

    let origin = options
        .origin
        .as_deref()
        .or_else(|| config.get("ORIGIN"))
        .unwrap_or(DEFAULT_ORIGIN);
    let (origin, url) = canonical_origin(origin).map_err(input_error)?;
    let origin = origin.to_owned();
    let project = options
        .project
        .as_deref()
        .or_else(|| config.get("PROJECT"))
        .map(str::to_owned)
        .map_or_else(default_project, Ok)?;
    validate_id(&project).map_err(input_error)?;

    let key = if has_env_credentials() {
        let key = Credentials::from_env(options.profile.as_deref())?
            .public_key()
            .map_err(input_error)?;
        workflow_catalog::bootstrap(parent)?;
        config.remove("PROFILE");
        key
    } else {
        let profile = options
            .profile
            .as_deref()
            .or_else(|| config.get("PROFILE"))
            .unwrap_or(keystore::DEFAULT_PROFILE)
            .to_owned();
        keystore::profile_name(&profile)?;
        workflow_catalog::bootstrap(parent)?;
        let key = setup::get_profile(&profile, None, None)?;
        config.set("PROFILE", &profile)?;
        key
    };
    config.set("ORIGIN", &origin)?;
    config.set("PROJECT", &project)?;
    config.save(&path)?;
    drop(lock);
    if let Err((_, error)) = workflow_catalog::after_local_init(parent) {
        eprintln!("Warning: workflow catalog update: {error}");
    }

    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "Configured project {project} at {origin} in {}.",
        path.display()
    )
    .map_err(failure)?;
    if crate::is_loopback(&url) {
        writeln!(
            stdout,
            "Start the local server with TIXOLOGY_OPERATOR={key}."
        )
        .map_err(failure)?;
    } else {
        writeln!(stdout, "Signing public key: {key}").map_err(failure)?;
    }
    writeln!(
        stdout,
        "Once the server is running and this key is authorized, run tix bootstrap."
    )
    .map_err(failure)
}

#[cfg(test)]
mod project_tests {
    use super::*;
    #[test]
    fn derives_valid_id_from_host_and_last_two_directories() {
        assert_eq!(
            project_name("atlas", Path::new("/src/repos/tixology")),
            "atlas-repos-tixology"
        );
        assert_eq!(
            project_name("atlas.example", Path::new("/")),
            "atlas-example"
        );
        assert_eq!(project_name("atlas", Path::new("/a b/f")), "atlas-a-b-f");
        assert!(validate_id(&project_name(&"a".repeat(100), Path::new(&"b".repeat(100)))).is_ok());
    }
}

#[cfg(test)]
mod scope_cli_tests {
    use crate::Options;
    use clap::Parser;

    #[test]
    fn worktree_requires_exactly_one_explicit_scope() {
        assert!(Options::try_parse_from(["tix", "init", "--worktree", "--task", "ticket"]).is_ok());
        assert!(
            Options::try_parse_from(["tix", "init", "--worktree", "--phase", "ticket"]).is_ok()
        );
        assert!(Options::try_parse_from(["tix", "init", "--worktree", "--full"]).is_ok());
        assert!(Options::try_parse_from(["tix", "init", "--worktree"]).is_err());
        assert!(Options::try_parse_from(["tix", "init", "--repo", "--full"]).is_err());
        assert!(Options::try_parse_from(["tix", "init", "--full"]).is_err());
        assert!(Options::try_parse_from(["tix", "init", "--global", "--repo"]).is_err());
        assert!(Options::try_parse_from(["tix", "init", "deploy", "--repo", "/clone"]).is_ok());
        assert!(
            Options::try_parse_from(["tix", "init", "--worktree", "--full", "--task", "ticket"])
                .is_err()
        );
    }
}

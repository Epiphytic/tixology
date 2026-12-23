use std::{
    env, fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    process::Command,
    time::SystemTime,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    CliError, Credentials, Options, canonical_origin, failure, init, input_error, keystore,
    lifecycle, nostr_public_key, validate_id,
};

type Result<T> = std::result::Result<T, CliError>;

mod worktree_generation;

pub(crate) struct Checkout {
    root: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
}

impl Checkout {
    pub(crate) fn discover(start: &Path) -> Result<Option<Self>> {
        let output = match Command::new("git")
            .current_dir(start)
            .env_remove("GIT_DIR")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_CONFIG_PARAMETERS")
            .env_remove("GIT_CEILING_DIRECTORIES")
            .env_remove("GIT_DISCOVERY_ACROSS_FILESYSTEM")
            .args([
                "rev-parse",
                "--path-format=absolute",
                "--show-toplevel",
                "--absolute-git-dir",
                "--git-common-dir",
            ])
            .output()
        {
            Ok(output) => output,
            Err(error) if error.kind() == ErrorKind::NotFound => return undiscovered(start),
            Err(error) => return Err(failure(error)),
        };
        if !output.status.success() {
            return undiscovered(start);
        }
        let path_error = || input_error("Git did not report the checkout and metadata paths");
        let paths = output.stdout.strip_suffix(b"\n").ok_or_else(path_error)?;
        let paths: Vec<_> = paths.split(|byte| *byte == b'\n').collect();
        let [root, git_dir, common_dir] = paths.as_slice() else {
            return Err(path_error());
        };
        let absolute = |path: &[u8]| {
            #[cfg(unix)]
            let path = {
                use std::os::unix::ffi::OsStrExt;
                Path::new(std::ffi::OsStr::from_bytes(path))
            };
            #[cfg(not(unix))]
            let path = Path::new(std::str::from_utf8(path).map_err(input_error)?);
            if !path.is_absolute() {
                return Err(path_error());
            }
            fs::canonicalize(path).map_err(failure)
        };
        let checkout = Self {
            root: absolute(root)?,
            git_dir: absolute(git_dir)?,
            common_dir: absolute(common_dir)?,
        };
        if !fs::canonicalize(start)
            .map_err(failure)?
            .starts_with(&checkout.root)
        {
            return Err(input_error(
                "Git reported a worktree root outside the current checkout",
            ));
        }
        if checkout.is_linked() {
            checkout.verify_linked()?;
        }
        Ok(Some(checkout))
    }

    pub(crate) fn is_linked(&self) -> bool {
        self.git_dir != self.common_dir
    }

    fn verify_linked(&self) -> Result<()> {
        let invalid = || input_error("Git worktree registration does not match this checkout");
        if self.git_dir.parent() != Some(self.common_dir.join("worktrees").as_path()) {
            return Err(invalid());
        }
        let backlink = fs::read(self.git_dir.join("gitdir")).map_err(|_| invalid())?;
        let path = backlink.strip_suffix(b"\n").unwrap_or(&backlink);
        #[cfg(unix)]
        let path = {
            use std::os::unix::ffi::OsStrExt;
            Path::new(std::ffi::OsStr::from_bytes(path))
        };
        #[cfg(not(unix))]
        let path = Path::new(std::str::from_utf8(path).map_err(input_error)?);
        let marker = self.root.join(".git");
        if !fs::symlink_metadata(&marker).is_ok_and(|metadata| metadata.is_file())
            || fs::canonicalize(self.git_dir.join(path)).ok().as_deref() != Some(&marker)
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(crate) fn common_dir(&self) -> &Path {
        &self.common_dir
    }

    pub(crate) fn worktree_root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn worktree_git_dir(&self) -> &Path {
        &self.git_dir
    }

    pub(crate) fn repository_binding(&self) -> Result<PathBuf> {
        location("repository", self.common_dir(), None)
    }

    pub(crate) fn trace_ids(&self) -> Result<(String, String)> {
        Ok((
            scope_id("repository", self.common_dir(), None)?,
            scope_id(
                "worktree",
                self.worktree_git_dir(),
                Some(self.worktree_root()),
            )?,
        ))
    }

    fn enrolled_repository(&self) -> Result<Option<Binding>> {
        let repository = Binding::read(&self.repository_binding()?)?;
        if let Some(repository) = &repository
            && !self.is_linked()
            && repository.checkout_root.as_deref() != Some(self.worktree_root())
        {
            return Err(input_error(
                "enrolled primary checkout does not match the Git worktree root",
            ));
        }
        Ok(repository)
    }

    pub(crate) fn trace_binding(&self) -> Result<Option<Binding>> {
        if let Some(binding) = self.read_worktree_binding()? {
            return Ok(Some(binding));
        }
        self.enrolled_repository()
    }

    fn read_worktree_binding(&self) -> Result<Option<Binding>> {
        match self.worktree_binding()? {
            Some(path) => Binding::read(&path),
            None => Ok(None),
        }
    }

    pub(crate) fn worktree_binding(&self) -> Result<Option<PathBuf>> {
        if self.is_linked() {
            worktree_location(self.worktree_git_dir(), self.worktree_root())
        } else {
            location(
                "worktree",
                self.worktree_git_dir(),
                Some(self.worktree_root()),
            )
            .map(Some)
        }
    }

    pub(crate) fn prepare_worktree_binding(&self) -> Result<PathBuf> {
        self.verify_linked()?;
        prepare_worktree_location(self.worktree_git_dir(), self.worktree_root())
    }
}

fn undiscovered(start: &Path) -> Result<Option<Checkout>> {
    if start
        .ancestors()
        .any(|dir| fs::symlink_metadata(dir.join(".git")).is_ok())
    {
        return Err(input_error("could not resolve Git checkout metadata"));
    }
    Ok(None)
}

fn scope_dir() -> Option<PathBuf> {
    let client = init::client_path()?;
    Some(
        client
            .parent()
            .expect("client path has a directory")
            .join("scopes"),
    )
}

pub(crate) fn worktree_location(metadata_dir: &Path, root: &Path) -> Result<Option<PathBuf>> {
    let metadata = fs::metadata(metadata_dir).map_err(failure)?;
    worktree_id(metadata_dir, root, &metadata, metadata.created().ok())?
        .map(binding_location)
        .transpose()
}

pub(crate) fn prepare_worktree_location(metadata_dir: &Path, root: &Path) -> Result<PathBuf> {
    if fs::metadata(metadata_dir)
        .map_err(failure)?
        .created()
        .is_err()
    {
        worktree_generation::ensure(metadata_dir)?;
    }
    worktree_location(metadata_dir, root)?
        .ok_or_else(|| input_error("Git worktree enrollment marker disappeared"))
}

fn worktree_id(
    metadata_dir: &Path,
    root: &Path,
    metadata: &fs::Metadata,
    created: Option<SystemTime>,
) -> Result<Option<String>> {
    let generation = worktree_generation::read(metadata_dir)?;
    if created.is_none() && generation.is_none() {
        return Ok(None);
    }
    // Marked checkouts keep their inode-based metadata input even if birth
    // time becomes available after enrollment.
    let created = if generation.is_some() { None } else { created };
    scope_id_with_metadata(
        "worktree",
        metadata_dir,
        Some(root),
        metadata,
        created,
        generation.as_ref(),
    )
    .map(Some)
}

fn location(scope: &str, metadata_dir: &Path, root: Option<&Path>) -> Result<PathBuf> {
    binding_location(scope_id(scope, metadata_dir, root)?)
}

fn binding_location(id: String) -> Result<PathBuf> {
    let directory =
        scope_dir().ok_or_else(|| input_error("set HOME or an absolute XDG_CONFIG_HOME"))?;
    Ok(directory.join(format!("{id}.json")))
}

fn scope_id(scope: &str, metadata_dir: &Path, root: Option<&Path>) -> Result<String> {
    let metadata = fs::metadata(metadata_dir).map_err(failure)?;
    scope_id_with_metadata(
        scope,
        metadata_dir,
        root,
        &metadata,
        metadata.created().ok(),
        None,
    )
}

fn scope_id_with_metadata(
    scope: &str,
    metadata_dir: &Path,
    root: Option<&Path>,
    metadata: &fs::Metadata,
    created: Option<SystemTime>,
    generation: Option<&[u8; 32]>,
) -> Result<String> {
    let mut digest = Sha256::new();
    digest.update(scope);
    digest.update(b"\0");
    digest.update(metadata_dir.as_os_str().as_encoded_bytes());
    if let Some(created) = created {
        let instant = created
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(failure)?;
        digest.update(b"\0birth\0");
        digest.update(instant.as_nanos().to_be_bytes());
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            digest.update(b"\0inode\0");
            digest.update(metadata.dev().to_be_bytes());
            digest.update(metadata.ino().to_be_bytes());
        }
    }
    if let Some(root) = root {
        digest.update(b"\0");
        digest.update(root.as_os_str().as_encoded_bytes());
    }
    if let Some(generation) = generation {
        digest.update(b"\0enrollment-v1\0");
        digest.update(generation);
    }
    Ok(hex::encode(digest.finalize()))
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub(crate) origin: String,
    pub(crate) project: String,
    pub(crate) profile: String,
    pub(crate) public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) checkout_root: Option<PathBuf>,
}

impl Binding {
    pub(crate) fn read(path: &Path) -> Result<Option<Self>> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(input_error("use a regular Git scope registration file")),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(failure(error)),
        }
        let contents = fs::read(path).map_err(failure)?;
        let binding: Self = serde_json::from_slice(&contents)
            .map_err(|error| input_error(format!("{}: {error}", path.display())))?;
        binding.validate()?;
        Ok(Some(binding))
    }

    // Called by scoped init while it holds the configuration lock.
    pub(crate) fn write(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let parent = path.parent().expect("binding path has a directory");
        fs::create_dir_all(parent).map_err(failure)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| failure("could not stage Git scope registration"))?;
        let staged = parent.join(format!(".scope-stage-{}", hex::encode(nonce)));
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&staged).map_err(failure)?;
        let result = (|| {
            serde_json::to_writer(&mut file, self).map_err(failure)?;
            file.write_all(b"\n").map_err(failure)?;
            file.sync_all().map_err(failure)?;
            fs::rename(&staged, path).map_err(failure)
        })();
        if result.is_err() {
            let _ = fs::remove_file(staged);
        }
        result
    }

    fn validate(&self) -> Result<()> {
        let (origin, _) = canonical_origin(&self.origin).map_err(input_error)?;
        if self.origin != origin {
            return Err(input_error(
                "Git scope registration requires a canonical origin",
            ));
        }
        validate_id(&self.project).map_err(input_error)?;
        keystore::profile_name(&self.profile)?;
        nostr_public_key(&self.public_key).map_err(input_error)?;
        Ok(())
    }

    pub(crate) fn check_target(&self, options: &Options) -> Result<()> {
        self.check_selected_target(options.origin.as_deref(), options.project.as_deref())
    }

    fn check_selected_target(&self, origin: Option<&str>, project: Option<&str>) -> Result<()> {
        if let Some(origin) = origin
            && canonical_origin(origin).map_err(input_error)?.0 != self.origin
        {
            return Err(input_error(
                "origin conflicts with the configured Git scope",
            ));
        }
        if let Some(project) = project
            && project != self.project
        {
            return Err(input_error(
                "project conflicts with the configured Git scope",
            ));
        }
        Ok(())
    }

    fn credentials(&self, preloaded: Option<Credentials>) -> Result<Credentials> {
        let credentials = match preloaded {
            Some(credentials) => credentials,
            None => Credentials::from_env(Some(&self.profile))?,
        };
        if credentials.public_key().map_err(input_error)? != self.public_key {
            return Err(input_error(
                "Git scope signer does not match its pinned public key",
            ));
        }
        Ok(credentials)
    }
}

fn configured_binding() -> Result<Option<(Binding, bool)>> {
    let Some(directory) = scope_dir() else {
        return Ok(None);
    };
    if !directory.try_exists().map_err(failure)? {
        return Ok(None);
    }
    let Some(checkout) = Checkout::discover(&env::current_dir().map_err(failure)?)? else {
        return Ok(None);
    };
    let worktree = checkout.read_worktree_binding()?;
    let repository = checkout.enrolled_repository()?;
    let worktree_enrolled = worktree.is_some();
    let Some(binding) = worktree.or(repository) else {
        return Ok(None);
    };
    Ok(Some((binding, checkout.is_linked() && !worktree_enrolled)))
}

/// Read the default enrolled signer and target without accessing credentials.
pub(crate) fn default_signing_binding(
    origin: Option<&str>,
    project: Option<&str>,
) -> Result<Option<Binding>> {
    let Some((binding, unconfigured_linked)) = configured_binding()? else {
        return Ok(None);
    };
    binding.check_selected_target(origin, project)?;
    if init::has_env_credentials() {
        return Err(inherited_signer_error());
    }
    if unconfigured_linked {
        return Err(input_error(
            "unconfigured linked worktree; run tix init --worktree or select a scoped identity",
        ));
    }
    Ok(Some(binding))
}

pub(crate) fn apply_defaults(
    options: &mut Options,
    explicit_signer: bool,
    explicit_site: bool,
    preloaded: &mut Option<Credentials>,
) -> Result<(bool, Option<Credentials>)> {
    let complete_target = match &options.site {
        Some(_) => explicit_site,
        None => options.origin.is_some() && options.project.is_some(),
    };
    if explicit_signer && complete_target {
        return Ok((true, None));
    }
    let Some((binding, unconfigured_linked)) = configured_binding()? else {
        return Ok((false, None));
    };
    if options.site.is_some() && (!explicit_site || !explicit_signer) {
        return Err(input_error(
            "a configured Git scope requires explicit --site and signing identity to override its target",
        ));
    }
    if explicit_signer {
        if options.site.is_none() {
            if !matches!(options.command, crate::Command::Whoami)
                && (options.origin.is_none() || options.project.is_none())
                && let Some(profile) = &options.profile
                && let Some((origin, project)) = lifecycle::project_target(profile)?
            {
                options.origin.get_or_insert(origin);
                options.project.get_or_insert(project);
            }
            options.origin.get_or_insert(binding.origin);
            options.project.get_or_insert(binding.project);
        }
        return Ok((true, None));
    }

    binding.check_target(options)?;
    let credentials = if init::has_env_credentials() {
        return Err(inherited_signer_error());
    } else if let Some(profile) = &options.profile {
        if !unconfigured_linked && *profile == binding.profile {
            binding.credentials(preloaded.take())?
        } else {
            // A launcher may supply a separately provisioned worker. A worktree
            // signer belongs to its own checkout even when the project matches.
            if lifecycle::is_worktree_profile(profile) {
                return Err(inherited_signer_error());
            }
            let Some((origin, project, public_key)) = lifecycle::managed_worker_target(profile)?
            else {
                return Err(inherited_signer_error());
            };
            if origin != binding.origin || project != binding.project {
                return Err(inherited_signer_error());
            }
            let credentials = match preloaded.take() {
                Some(credentials) => credentials,
                None => Credentials::from_env(Some(profile))?,
            };
            if credentials.public_key().map_err(input_error)? != public_key {
                return Err(input_error(
                    "managed worker does not match its pinned public key",
                ));
            }
            credentials
        }
    } else {
        if unconfigured_linked {
            return Err(input_error(
                "unconfigured linked worktree; run tix init --worktree or select a scoped identity",
            ));
        }
        let credentials = binding.credentials(preloaded.take())?;
        options.profile = Some(binding.profile);
        credentials
    };
    options.origin.get_or_insert(binding.origin);
    options.project.get_or_insert(binding.project);
    Ok((true, Some(credentials)))
}

fn inherited_signer_error() -> CliError {
    input_error("inherited credentials conflict with the configured Git scope")
}

fn binding_report(
    checkout: Option<&Checkout>,
    worktree: Option<&Binding>,
    repository: Option<&Binding>,
    configuration_available: bool,
) -> serde_json::Value {
    let linked = checkout.is_some_and(Checkout::is_linked);
    let binding = worktree.or(if linked { None } else { repository });
    let (state, next_action) = if binding.is_some() {
        ("configured", None)
    } else if checkout.is_some() && !configuration_available {
        (
            "configuration_directory_unavailable",
            Some("Set an absolute XDG_CONFIG_HOME or HOME to inspect the checkout binding."),
        )
    } else if linked {
        (
            "unconfigured_linked_worktree",
            Some(
                "Run tix init --worktree from this checkout in an operator shell outside the signing session, or explicitly select a scoped identity and target.",
            ),
        )
    } else if checkout.is_some() {
        (
            "unconfigured_checkout",
            Some("Check tix init --help or explicitly select a signing profile and target."),
        )
    } else {
        (
            "outside_git_checkout",
            Some("Run this command in the intended Git checkout to inspect its binding."),
        )
    };
    serde_json::json!({
        "state": state,
        "checkout": checkout.map(|checkout| serde_json::json!({
            "kind": if linked { "linked" } else { "primary" },
            "root": checkout.worktree_root(),
        })),
        "binding": binding.map(public_reference),
        "repository_target": repository.filter(|_| linked && worktree.is_none()).map(|repository| {
            serde_json::json!({"origin": repository.origin, "project": repository.project})
        }),
        "next_action": next_action,
    })
}

fn public_reference(binding: &Binding) -> serde_json::Value {
    serde_json::json!({
        "origin": binding.origin,
        "project": binding.project,
        "profile": binding.profile,
        "public_key": binding.public_key,
    })
}

pub(crate) fn print_binding_diagnostic(options: &Options) -> Result<()> {
    let checkout = Checkout::discover(&env::current_dir().map_err(failure)?)?;
    let configuration_available = scope_dir().is_some();
    let (worktree, repository) = match checkout.as_ref().filter(|_| configuration_available) {
        Some(checkout) => {
            let worktree = checkout.read_worktree_binding()?;
            let repository = if worktree.is_none() {
                checkout.enrolled_repository()?
            } else {
                None
            };
            (worktree, repository)
        }
        None => (None, None),
    };
    let mut report = binding_report(
        checkout.as_ref(),
        worktree.as_ref(),
        repository.as_ref(),
        configuration_available,
    );
    let binding = worktree.as_ref().or(repository.as_ref());
    report["selection"] = serde_json::json!({
        "explicit_identity_file": options.identity_file.is_some(),
        "explicit_site": options.site.is_some(),
        "environment_key_present": init::has_env_credentials(),
        "requested_profile": options.profile.as_deref().map(keystore::profile_name).transpose()?,
        "target_conflicts_with_registration": binding.map(|binding| binding.check_target(options).is_err()),
    });
    writeln!(std::io::stdout().lock(), "{report}").map_err(failure)
}

fn registered_workspace(workspace: &Path, origin: &str, project: &str) -> Result<Binding> {
    canonical_origin(origin).map_err(input_error)?;
    validate_id(project).map_err(input_error)?;
    let path = workspace.canonicalize().map_err(failure)?;
    let unbound = || input_error("expected the root of a registered linked Git worktree");
    let checkout = Checkout::discover(&path)?.ok_or_else(unbound)?;
    if !checkout.is_linked() || checkout.worktree_root() != path {
        return Err(unbound());
    }
    let registration = checkout.worktree_binding()?.ok_or_else(unbound)?;
    match fs::symlink_metadata(registration.with_extension("pending.json")) {
        Ok(_) => {
            return Err(input_error(
                "worktree enrollment is pending. Reconcile enrollment in an operator shell before looking up the signer.",
            ));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(failure(error)),
    }
    let binding = Binding::read(&registration)?.ok_or_else(unbound)?;
    if !lifecycle::is_worktree_profile(&binding.profile) || binding.checkout_root.is_some() {
        return Err(input_error(
            "linked worktree registration does not identify a managed worktree signer",
        ));
    }
    binding.check_selected_target(Some(origin), Some(project))?;
    Ok(binding)
}

pub(crate) fn print_workspace(options: &Options, workspace: Option<&Path>) -> Result<()> {
    if let Some(workspace) = workspace {
        let (Some(origin), Some(project)) = (options.origin.as_deref(), options.project.as_deref())
        else {
            return Err(input_error(
                "tix credentials workspace --workspace PATH requires --origin and --project or the target inherited from the signing session",
            ));
        };
        let binding = registered_workspace(workspace, origin, project)?;
        return writeln!(std::io::stdout().lock(), "{}", public_reference(&binding))
            .map_err(failure);
    }
    if options.site.is_some()
        || options.profile.is_some()
        || options.identity_file.is_some()
        || init::has_env_credentials()
    {
        return Err(input_error(
            "workspace credentials require the bound worktree signer",
        ));
    }
    let unbound = || input_error("no Tixology worktree binding");
    let checkout =
        Checkout::discover(&env::current_dir().map_err(failure)?)?.ok_or_else(unbound)?;
    let binding = match checkout.read_worktree_binding()? {
        Some(binding) => binding,
        None if !checkout.is_linked() => checkout.enrolled_repository()?.ok_or_else(unbound)?,
        None => return Err(unbound()),
    };
    binding.check_target(options)?;
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer(&mut stdout, &public_reference(&binding)).map_err(failure)?;
    writeln!(stdout).map_err(failure)
}

#[cfg(test)]
mod tests;

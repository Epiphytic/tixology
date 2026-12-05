use super::{InitArgs, client_path, has_env_credentials, open_config, project_at};
use crate::{
    CliError, Credentials, Options, Request, canonical_origin, failure, input_error, keystore,
    lifecycle, response,
    scope_config::{Binding, Checkout},
    setup::{
        self, Site, SiteConfig,
        config::{Config, lock},
    },
    unknown_outcome, validate_id, validate_path,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use ureq::http::Method;
use url::Url;

type Result<T> = std::result::Result<T, CliError>;

const MAINTAINER: &[(&str, &[&str])] = &[
    ("/task/", &["read", "write", "claim", "suggest", "approve"]),
    ("/spec/", &["read", "write", "suggest", "approve"]),
    ("/history/", &["read", "append"]),
];

pub(super) fn run(args: &InitArgs, options: &Options) -> Result<()> {
    if has_env_credentials() {
        return Err(input_error(
            "scoped initialization uses native signing profiles",
        ));
    }
    if args.global {
        return configure_global(options);
    }
    let checkout = Checkout::discover(&env::current_dir().map_err(failure)?)?
        .ok_or_else(|| input_error("run scoped initialization inside a Git checkout"))?;
    if args.repo {
        if checkout.is_linked() {
            return Err(input_error(
                "enroll the repository from its primary checkout",
            ));
        }
        enroll_repository(&checkout, options)
    } else {
        if !checkout.is_linked() {
            return Err(input_error("--worktree requires a linked Git worktree"));
        }
        enroll_worktree(&checkout, args, options)
    }
}

fn global_path() -> Result<PathBuf> {
    client_path()
        .map(|path| path.with_file_name("authority.env"))
        .ok_or_else(|| input_error("set HOME or an absolute XDG_CONFIG_HOME"))
}

fn deployment_key(origin: &str, field: &str) -> String {
    let origin_hash = hex::encode_upper(Sha256::digest(origin));
    format!("DEPLOYMENT_{origin_hash}_{field}")
}

fn site_key(site: &str) -> Result<String> {
    Site::parse(site)?;
    Ok(format!(
        "SITE_{}_ORIGIN",
        site.to_ascii_uppercase().replace('-', "_")
    ))
}

fn selected_origin(config: &Config, options: &Options) -> Result<String> {
    let origin = if let Some(site) = &options.site {
        config.get(&site_key(site)?).ok_or_else(|| {
            input_error(format!(
                "register site {site} with tix --site {site} init --global"
            ))
        })?
    } else {
        options
            .origin
            .as_deref()
            .or_else(|| config.get("ACTIVE_ORIGIN"))
            .ok_or_else(|| input_error("configure a deployment with tix init --global first"))?
    };
    Ok(canonical_origin(origin).map_err(input_error)?.0.to_owned())
}

fn direct_deployment(config: &Config, options: &Options) -> Result<(String, String)> {
    let origin = selected_origin(config, options)?;
    let profile = options
        .profile
        .as_deref()
        .or_else(|| config.get(&deployment_key(&origin, "EPOCH_PROFILE")))
        .ok_or_else(|| input_error("select the active deployment key with --profile"))?;
    Ok((origin, profile.to_owned()))
}

fn configure_global(options: &Options) -> Result<()> {
    if options.identity_file.is_some() {
        return Err(input_error(
            "global setup requires an active deployment epoch profile",
        ));
    }
    if options.project.is_some() {
        return Err(input_error(
            "select a project when enrolling the repository",
        ));
    }
    let path = global_path()?;
    let _lock = lock_for(&path)?;
    let mut config = open_config(&path)?;
    let (origin, profile, credentials, cold_profile, cold_keychain, expected_cold) =
        if let Some(name) = &options.site {
            let site = SiteConfig::load(name)?;
            let profile = site.profile(false);
            if options
                .profile
                .as_deref()
                .is_some_and(|value| value != profile)
            {
                return Err(input_error(
                    "profile must match the site's active epoch profile",
                ));
            }
            let credentials = site.credentials(false)?;
            let cold_profile = site.profile(true);
            let cold_root = site.cold_root()?.to_owned();
            let cold_keychain = site.cold_keychain().map(Path::to_path_buf);
            (
                site.origin,
                profile,
                credentials,
                Some(cold_profile),
                cold_keychain,
                Some(cold_root),
            )
        } else {
            let (origin, profile) = direct_deployment(&config, options)?;
            let credentials = signer(&profile, None)?;
            (origin, profile, credentials, None, None, None)
        };
    check_target(options, &origin, None)?;
    let status = setup::read_status(&origin)?;
    let public_key = credentials.public_key().map_err(input_error)?;
    let (_, cold_root) = epoch(&status, &public_key)?;
    if expected_cold.is_some_and(|value| value != cold_root) {
        return Err(input_error(
            "the deployment cold root differs from its existing pin",
        ));
    }
    let cold_root_key = deployment_key(&origin, "COLD_ROOT");
    if config
        .get(&cold_root_key)
        .is_some_and(|value| value != cold_root)
    {
        return Err(input_error(
            "the deployment cold root differs from its existing pin",
        ));
    }
    if let Some(name) = &options.site {
        config.set(&site_key(name)?, &origin)?;
    }
    if let Some(cold_profile) = cold_profile {
        config.set(&deployment_key(&origin, "COLD_PROFILE"), &cold_profile)?;
        let keychain_key = deployment_key(&origin, "COLD_KEYCHAIN");
        config.remove(&keychain_key);
        if let Some(path) = cold_keychain {
            config.set(
                &keychain_key,
                path.to_str()
                    .ok_or_else(|| input_error("use a UTF-8 keychain path"))?,
            )?;
        }
    }
    config.set("ACTIVE_ORIGIN", &origin)?;
    config.set(&cold_root_key, cold_root)?;
    config.set(&deployment_key(&origin, "EPOCH_PROFILE"), &profile)?;
    config.set(&deployment_key(&origin, "EPOCH_PUBLIC_KEY"), &public_key)?;
    config.save(&path)?;
    println!("Configured deployment {origin} with epoch profile {profile}.");
    Ok(())
}

fn epoch<'a>(status: &'a Value, public_key: &str) -> Result<(&'a str, &'a str)> {
    let cold_root = status["cold_root"]
        .as_str()
        .ok_or_else(|| input_error("deployment did not report its cold root"))?;
    crate::nostr_public_key(cold_root).map_err(input_error)?;
    if status["cold_revoked"] != false || status["epoch"]["recipient"] != public_key {
        return Err(input_error(
            "the selected identity is not the deployment's active epoch",
        ));
    }
    let id = status["epoch"]["id"]
        .as_str()
        .ok_or_else(|| input_error("deployment did not report its active epoch ID"))?;
    validate_id(id).map_err(input_error)?;
    Ok((id, cold_root))
}

fn lock_for(path: &Path) -> Result<fs::File> {
    fs::create_dir_all(path.parent().expect("configuration has a parent")).map_err(failure)?;
    lock(path)
}

fn signer(profile: &str, expected: Option<&str>) -> Result<Credentials> {
    let credentials = Credentials::Nostr(keystore::load(profile)?);
    if let Some(expected) = expected
        && credentials.public_key().map_err(input_error)? != expected
    {
        return Err(input_error(
            "signing profile does not match its pinned public key",
        ));
    }
    Ok(credentials)
}

fn check_target(options: &Options, origin: &str, project: Option<&str>) -> Result<()> {
    if let Some(selected) = &options.origin
        && canonical_origin(selected).map_err(input_error)?.0 != origin
    {
        return Err(input_error(
            "origin differs from the selected enrollment target",
        ));
    }
    if let Some(project) = project
        && options
            .project
            .as_deref()
            .is_some_and(|selected| selected != project)
    {
        return Err(input_error(
            "project differs from the selected enrollment target",
        ));
    }
    Ok(())
}

fn project_request(
    binding: &Binding,
    credentials: &Credentials,
    request: Request,
) -> Result<Value> {
    let url = request
        .url(&binding.origin, &binding.project)
        .map_err(input_error)?;
    query(request, url, credentials)
}

fn query(request: Request, url: Url, credentials: &Credentials) -> Result<Value> {
    let mut reply = response(request, url, credentials)?;
    let bytes = reply.body_mut().read_to_vec().map_err(unknown_outcome)?;
    serde_json::from_slice(&bytes).map_err(unknown_outcome)
}

fn profile_name(prefix: &str) -> Result<String> {
    let mut entropy = [0u8; 12];
    getrandom::fill(&mut entropy).map_err(|_| failure("random source unavailable"))?;
    Ok(format!("{prefix}-{}", hex::encode(entropy)))
}

fn report(binding: &Binding) {
    println!(
        "Configured project {} at {} with signing profile {}.",
        binding.project, binding.origin, binding.profile
    );
    println!("Signing public key: {}", binding.public_key);
}

fn repository_target(
    config: &Config,
    journal: &Config,
    options: &Options,
    root: &Path,
) -> Result<(String, String)> {
    let origin = if options.origin.is_none()
        && options.site.is_none()
        && let Some(original) = journal.get("ORIGIN")
    {
        canonical_origin(original)
            .map_err(input_error)?
            .0
            .to_owned()
    } else {
        selected_origin(config, options)?
    };
    let project = options
        .project
        .as_deref()
        .or_else(|| journal.get("PROJECT"))
        .map(str::to_owned)
        .map_or_else(|| project_at(root), Ok)?;
    Ok((origin, project))
}

fn enroll_repository(checkout: &Checkout, options: &Options) -> Result<()> {
    if options.profile.is_some() || options.identity_file.is_some() {
        return Err(input_error(
            "repository enrollment uses the deployment credentials configured by tix init --global",
        ));
    }
    let path = checkout.repository_binding()?;
    let _lock = lock_for(&path)?;
    if let Some(binding) = Binding::read(&path)? {
        if binding.checkout_root.as_deref() != Some(checkout.worktree_root()) {
            return Err(input_error(
                "repository enrollment belongs to a different checkout",
            ));
        }
        if options.site.is_some()
            && selected_origin(&open_config(&global_path()?)?, options)? != binding.origin
        {
            return Err(input_error(
                "site differs from the selected enrollment target",
            ));
        }
        check_target(options, &binding.origin, Some(&binding.project))?;
        signer(&binding.profile, Some(&binding.public_key))?;
        report(&binding);
        return Ok(());
    }

    let config = open_config(&global_path()?)?;
    let operation = path.with_extension("provision.env");
    let mut journal = open_config(&operation)?;
    let (selected, project) =
        repository_target(&config, &journal, options, checkout.worktree_root())?;
    let origin = selected.as_str();
    let project = project.as_str();
    if journal.get("PROFILE").is_some()
        && (journal.get("ORIGIN") != Some(origin) || journal.get("PROJECT") != Some(project))
    {
        return Err(input_error(
            "retry repository enrollment with its original origin and project",
        ));
    }
    let get = |name| {
        config
            .get(&deployment_key(origin, name))
            .ok_or_else(|| input_error("register the deployment with tix init --global first"))
    };
    let epoch_profile = get("EPOCH_PROFILE")?;
    let epoch_public = get("EPOCH_PUBLIC_KEY")?;
    validate_id(project).map_err(input_error)?;
    check_target(options, origin, Some(project))?;
    let credentials = signer(epoch_profile, Some(epoch_public))?;
    let status = setup::read_status(origin)?;
    let (epoch, cold_root) = epoch(&status, epoch_public)?;
    if get("COLD_ROOT")? != cold_root {
        return Err(input_error(
            "the deployment cold root differs from its existing pin",
        ));
    }
    let pending = path.with_extension("pending.json");
    let profile = if let Some(profile) = journal.get("PROFILE") {
        if journal.get("EPOCH_ID") != Some(epoch) || journal.get("ISSUER") != Some(epoch_public) {
            return Err(input_error(format!(
                "the deployment epoch changed during repository enrollment. Reconcile the old deployment grants before restarting enrollment. The journal is {} and the pending binding is {}",
                operation.display(),
                pending.display()
            )));
        }
        profile.to_owned()
    } else {
        let profile = profile_name("repo")?;
        journal.set("PROFILE", &profile)?;
        journal.set("ORIGIN", origin)?;
        journal.set("PROJECT", project)?;
        journal.set("EPOCH_ID", epoch)?;
        journal.set("ISSUER", epoch_public)?;
        journal.save(&operation)?;
        profile
    };
    let binding = match Binding::read(&pending)? {
        Some(binding)
            if binding.origin == origin
                && binding.project == project
                && binding.profile == profile
                && binding.checkout_root.as_deref() == Some(checkout.worktree_root()) =>
        {
            binding
        }
        Some(_) => {
            return Err(input_error(
                "pending repository enrollment differs from its provisioning record",
            ));
        }
        None => {
            let binding = Binding {
                origin: origin.to_owned(),
                project: project.to_owned(),
                public_key: setup::get_profile(&profile, None, None)?,
                profile,
                checkout_root: Some(checkout.worktree_root().to_path_buf()),
            };
            binding.write(&pending)?;
            binding
        }
    };
    let key = signer(&binding.profile, Some(&binding.public_key))?;
    let bootstrap = || {
        project_request(
            &binding,
            &key,
            Request::post("/bootstrap", json!({"recipient": binding.public_key})),
        )
    };
    // Deployment grant IDs are stable for the pending recipient and project. A
    // committed POST whose reply was lost is confirmed by project bootstrap.
    for (index, (branch, actions)) in MAINTAINER.iter().enumerate() {
        let route = format!("{}/grants", setup::AUTHORITY);
        let request = Request::post(
            &route,
            json!({
                "id": format!("{}-{index}", binding.profile),
                "parent_id": epoch,
                "recipient": binding.public_key,
                "project": project,
                "branch": branch,
                "actions": actions,
                "delegable": true,
            }),
        );
        let url = Url::parse(&format!("{origin}{route}")).map_err(input_error)?;
        match query(request, url, &credentials) {
            Ok(_) => {}
            Err((1, error)) if is_duplicate_ledger_grant(&error.to_string()) => {}
            Err(error) => return Err(error),
        }
    }
    let result = bootstrap()?;
    if !matches_maintainer_grants(&result, epoch_public, &binding.public_key) {
        return Err(input_error(
            "project returned unexpected repository maintainer grants",
        ));
    }
    binding.write(&path)?;
    // The active binding supersedes the pending record. A crash after the
    // rename can leave that record on disk without changing the signer.
    fs::remove_file(pending).map_err(failure)?;
    report(&binding);
    Ok(())
}

fn is_duplicate_ledger_grant(error: &str) -> bool {
    let Some((status, body)) = error.split_once('\n') else {
        return false;
    };
    status.starts_with("HTTP 409 ")
        && serde_json::from_str::<Value>(body)
            .is_ok_and(|body| body["error"] == "deployment grant ID already exists")
}

fn matches_maintainer_grants(result: &Value, issuer: &str, recipient: &str) -> bool {
    result["grants"].as_array().is_some_and(|grants| {
        grants.len() == MAINTAINER.len()
            && MAINTAINER.iter().all(|(branch, actions)| {
                grants.iter().any(|grant| {
                    grant["branch"] == *branch
                        && grant["issuer"] == issuer
                        && grant["recipient"] == recipient
                        && grant["delegable"] == true
                        && grant["actions"].as_array().is_some_and(|granted| {
                            granted.len() == actions.len()
                                && actions
                                    .iter()
                                    .all(|action| granted.iter().any(|entry| entry == *action))
                        })
                })
            })
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Full,
    Phase,
    Task,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Phase => "phase",
            Self::Task => "task",
        }
    }
}

fn worktree_grants(scope: Scope, branch: &str) -> Vec<Value> {
    let grants: &[(&str, &[&str])] = match scope {
        Scope::Full => MAINTAINER,
        Scope::Phase => &[
            (branch, &["read", "write", "claim", "suggest", "approve"]),
            ("/spec/", &["read"]),
            ("/history/", &["read"]),
        ],
        Scope::Task => &[
            (branch, &["read", "write", "claim", "suggest"]),
            ("/spec/", &["read"]),
            ("/history/", &["read"]),
        ],
    };
    grants
        .iter()
        .flat_map(|(branch, actions)| {
            actions
                .iter()
                .map(move |action| json!({"action":action,"branch":branch}))
        })
        .collect()
}

fn enroll_worktree(checkout: &Checkout, args: &InitArgs, options: &Options) -> Result<()> {
    if options.site.is_some() || options.profile.is_some() || options.identity_file.is_some() {
        return Err(input_error(
            "worktree enrollment uses the repository's enrolled project and signer",
        ));
    }
    let repository = Binding::read(&checkout.repository_binding()?)?
        .ok_or_else(|| input_error("enroll the primary checkout with tix init --repo first"))?;
    check_target(options, &repository.origin, Some(&repository.project))?;

    let path = checkout.worktree_binding()?;
    let _lock = lock_for(&path)?;
    let (scope, id) = if args.full {
        (Scope::Full, None)
    } else if let Some(id) = args.phase.as_deref() {
        (Scope::Phase, Some(id))
    } else {
        (Scope::Task, args.task.as_deref())
    };
    let operation = path.with_extension("provision.env");
    let mut config = open_config(&operation)?;
    let active = Binding::read(&path)?;
    if let Some(stored) = config.get("SCOPE") {
        if stored != scope.name()
            || config.get("NODE") != id
            || config.get("ISSUER") != Some(&repository.public_key)
        {
            return Err(input_error(
                "retry worktree enrollment with its original scope and repository",
            ));
        }
    } else if active.is_some() {
        return Err(input_error(
            "worktree enrollment is missing its scope record",
        ));
    }
    if let Some(binding) = active {
        if binding.origin != repository.origin
            || binding.project != repository.project
            || config.get("PROFILE") != Some(&binding.profile)
        {
            return Err(input_error("worktree enrollment target changed"));
        }
        signer(&binding.profile, Some(&binding.public_key))?;
        report(&binding);
        return Ok(());
    }

    let credentials = signer(&repository.profile, Some(&repository.public_key))?;
    let branch = if let Some(id) = id {
        validate_id(id).map_err(input_error)?;
        let node = project_request(
            &repository,
            &credentials,
            Request::new(Method::GET, format!("/nodes/{id}"), None),
        )?;
        let branch = node["path"]
            .as_str()
            .filter(|branch| branch.starts_with("/task/") && *branch != "/task/")
            .ok_or_else(|| input_error("scope must name a task subtree"))?;
        validate_path(branch).map_err(input_error)?;
        branch.to_owned()
    } else {
        "/task/".to_owned()
    };
    if config.get("BRANCH").is_some_and(|stored| stored != branch) {
        return Err(input_error("the enrollment scope's task path changed"));
    }
    let profile = if let Some(profile) = config.get("PROFILE") {
        profile.to_owned()
    } else {
        let profile = profile_name("tree")?;
        config.set("PROFILE", &profile)?;
        config.set("SCOPE", scope.name())?;
        if let Some(id) = id {
            config.set("NODE", id)?;
        }
        config.set("BRANCH", &branch)?;
        config.set("ISSUER", &repository.public_key)?;
        config.save(&operation)?;
        profile
    };

    let pending = path.with_extension("pending.json");
    let binding = match Binding::read(&pending)? {
        Some(binding)
            if binding.origin == repository.origin
                && binding.project == repository.project
                && binding.profile == profile =>
        {
            binding
        }
        Some(_) => return Err(input_error("worktree enrollment target changed")),
        None => {
            let public_key = lifecycle::scoped_worktree(
                &profile,
                &repository.origin,
                &repository.project,
                checkout.worktree_root(),
                &path,
            )?;
            let binding = Binding {
                origin: repository.origin,
                project: repository.project,
                public_key,
                profile,
                checkout_root: None,
            };
            binding.write(&pending)?;
            binding
        }
    };
    signer(&binding.profile, Some(&binding.public_key))?;
    project_request(
        &binding,
        &credentials,
        Request::post(
            "/tasks/provision",
            json!({
                "idempotency_key": binding.profile,
                "assignee": binding.public_key,
                "grants": worktree_grants(scope, &branch),
                "nogrants": scope == Scope::Task,
            }),
        ),
    )?;
    binding.write(&path)?;
    fs::remove_file(pending).map_err(failure)?;
    report(&binding);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options {
            origin: None,
            site: None,
            project: None,
            profile: None,
            identity_file: None,
            command: crate::Command::Pubkey,
        }
    }

    #[test]
    fn repository_resume_uses_the_original_inferred_target() {
        let fixture = env::temp_dir().join(profile_name("config").unwrap());
        let mut config = open_config(&fixture).unwrap();
        let mut journal = open_config(&fixture).unwrap();
        config
            .set("ACTIVE_ORIGIN", "https://prod.example.test")
            .unwrap();
        let origin = "https://dev.example.test";
        journal.set("ORIGIN", origin).unwrap();
        journal.set("PROJECT", "original-project").unwrap();
        assert_eq!(
            repository_target(&config, &journal, &options(), Path::new("/any/path")).unwrap(),
            (origin.into(), "original-project".into())
        );
    }

    #[test]
    fn global_repeat_resolves_only_the_selected_deployment_profile() {
        let fixture = env::temp_dir().join(profile_name("config").unwrap());
        let mut config = open_config(&fixture).unwrap();
        let origin = "https://dev.example.test";
        let other = "https://prod.example.test";
        config.set("ACTIVE_ORIGIN", origin).unwrap();
        config
            .set(&deployment_key(origin, "EPOCH_PROFILE"), "dev-epoch")
            .unwrap();
        let defaults = options();
        assert_eq!(
            direct_deployment(&config, &defaults).unwrap(),
            (origin.into(), "dev-epoch".into())
        );

        let explicit = Options {
            origin: Some(other.into()),
            ..options()
        };
        assert!(direct_deployment(&config, &explicit).is_err());
        config
            .set(&deployment_key(other, "EPOCH_PROFILE"), "prod-epoch")
            .unwrap();
        assert_eq!(
            direct_deployment(&config, &explicit).unwrap(),
            (other.into(), "prod-epoch".into())
        );
    }
}

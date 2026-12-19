use super::{InitArgs, client_path, has_env_credentials, open_config, project_at};
use crate::{
    CliError, Credentials, Options, Request, canonical_origin, failure, input_error, keystore,
    lifecycle, response,
    scope_config::{Binding, Checkout},
    setup::{
        self, Site, SiteConfig,
        config::{Config, lock},
    },
    unknown_outcome, validate_id, validate_path, workflow_catalog,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tungstenite::handshake::{client::generate_key, derive_accept_key};
use ureq::http::{self, Method, StatusCode};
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
    let lock = lock_for(&path)?;
    let mut config = open_config(&path)?;
    let directory = path.parent().expect("configuration has a parent");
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
            keystore::profile_name(&profile)?;
            check_target(options, &site.origin, None)?;
            let cold_root = site.cold_root()?.to_owned();
            site.validate_working_binding()?;
            workflow_catalog::bootstrap(directory)?;
            let credentials = site.credentials(false)?;
            let cold_profile = site.profile(true);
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
            keystore::profile_name(&profile)?;
            workflow_catalog::bootstrap(directory)?;
            let credentials = signer(&profile, None)?;
            (origin, profile, credentials, None, None, None)
        };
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
    drop(lock);
    if let Err((_, error)) = workflow_catalog::after_local_init(directory) {
        eprintln!("Warning: workflow catalog update: {error}");
    }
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

fn verify_live_worktree(
    binding: &Binding,
    credentials: &Credentials,
    scope_id: Option<&str>,
    branch: &str,
) -> Result<()> {
    if let Some(id) = scope_id {
        let node = project_request(
            binding,
            credentials,
            Request::new(Method::GET, format!("/nodes/{id}"), None),
        )?;
        if node["id"] != id || node["path"] != branch {
            return Err(input_error(
                "the scoped signer could not verify the enrolled task path",
            ));
        }
        return Ok(());
    }

    // A branch watch authorizes its entire prefix even when there are no
    // nodes yet. Check only the upgrade reply and immediately drop the HTTP
    // connection instead of subscribing to events.
    let request = Request::new(Method::GET, "/watch?branch=/task/", None);
    let url = request
        .url(&binding.origin, &binding.project)
        .map_err(input_error)?;
    let key = generate_key();
    let mut outgoing = http::Request::builder()
        .method(Method::GET)
        .uri(url.as_str())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", &key);
    credentials.headers(
        &request,
        &url,
        outgoing
            .headers_mut()
            .ok_or_else(|| input_error("invalid watch request"))?,
    )?;
    let reply = crate::http_agent(&url, Duration::from_secs(5))
        .run(outgoing.body(()).map_err(input_error)?)
        .map_err(unknown_outcome)?;
    if reply.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(failure(format!(
            "could not verify the worktree's task authority: HTTP {}",
            reply.status()
        )));
    }
    if reply
        .headers()
        .get("Sec-WebSocket-Accept")
        .is_none_or(|accept| accept != derive_accept_key(key.as_bytes()).as_str())
    {
        return Err(failure(
            "invalid watch upgrade reply while verifying worktree grants",
        ));
    }
    Ok(())
}

fn verify_worktree_grants(
    reply: &Value,
    issuer: &str,
    recipient: &str,
    grants: &[Value],
    delegable: bool,
) -> Result<()> {
    let mut expected: BTreeSet<_> = grants
        .iter()
        .map(|grant| (grant["branch"].as_str(), grant["action"].as_str()))
        .collect();
    let valid = reply.get("task") == Some(&Value::Null)
        && reply["grants"].as_array().is_some_and(|granted| {
            granted.iter().all(|grant| {
                grant["issuer"] == issuer
                    && grant["recipient"] == recipient
                    && grant["delegable"] == delegable
                    && grant.get("revoked_at") == Some(&Value::Null)
                    && grant["actions"].as_array().is_some_and(|actions| {
                        actions.len() == 1
                            && expected.remove(&(grant["branch"].as_str(), actions[0].as_str()))
                    })
            })
        })
        && expected.is_empty();
    if !valid {
        return Err(failure("project returned unexpected worktree grants"));
    }
    Ok(())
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

    let path = checkout.prepare_worktree_binding()?;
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
    let prior = Binding::read(&pending)?;
    let replay = prior.is_some();
    let binding = match prior {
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
    let scoped_credentials = signer(&binding.profile, Some(&binding.public_key))?;
    let grants = worktree_grants(scope, &branch);
    let delegable = scope != Scope::Task;
    let reply = project_request(
        &binding,
        &credentials,
        Request::post(
            "/tasks/provision",
            json!({
                "idempotency_key": binding.profile,
                "assignee": binding.public_key,
                "grants": grants,
                "nogrants": !delegable,
            }),
        ),
    )?;
    verify_worktree_grants(
        &reply,
        &repository.public_key,
        &binding.public_key,
        &grants,
        delegable,
    )?;
    if replay {
        verify_live_worktree(&binding, &scoped_credentials, id, &branch)?;
    }
    binding.write(&path)?;
    fs::remove_file(pending).map_err(failure)?;
    report(&binding);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn interrupted_worktree_replay_requires_live_authorization() {
        for (node, branch, status) in [
            (Some("ticket"), "/task/ticket/", 404),
            (Some("ticket"), "/task/ticket/", 200),
            (None, "/task/", 101),
            (None, "/task/", 403),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let child = Credentials::Nostr(zeroize::Zeroizing::new(format!("{:064x}", 1)));
            let binding = Binding {
                origin,
                project: "example".into(),
                profile: "test".into(),
                public_key: child.public_key().unwrap(),
                checkout_root: None,
            };
            let server = thread::spawn(move || {
                let (mut connection, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&connection);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if node.is_some() {
                    assert!(line.starts_with("GET /projects/example/nodes/ticket "));
                } else {
                    assert!(line.starts_with("GET /projects/example/watch?branch=/task/ "));
                }
                let mut key = String::new();
                let mut authorized = false;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    let (name, value) = line.split_once(':').unwrap();
                    if name.eq_ignore_ascii_case("sec-websocket-key") {
                        key = value.trim().into();
                    }
                    authorized |= name.eq_ignore_ascii_case("authorization");
                }
                assert!(authorized);
                if status == 101 {
                    let accept = tungstenite::handshake::derive_accept_key(key.as_bytes());
                    write!(connection, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
                } else {
                    let body = r#"{"id":"ticket","path":"/task/ticket/"}"#;
                    write!(connection, "HTTP/1.1 {status} Reply\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                }
            });
            let verified = verify_live_worktree(&binding, &child, node, branch).is_ok();
            assert_eq!(verified, matches!(status, 200 | 101), "status {status}");
            server.join().unwrap();
        }
    }

    #[test]
    fn cached_provision_reply_must_match_every_requested_grant() {
        let grants = vec![
            json!({"action":"read","branch":"/task/ticket/"}),
            json!({"action":"write","branch":"/task/ticket/"}),
        ];
        let read = json!({"actions":["read"],"branch":"/task/ticket/","issuer":"repo","recipient":"child","delegable":false,"revoked_at":null});
        let write = json!({"actions":["write"],"branch":"/task/ticket/","issuer":"repo","recipient":"child","delegable":false,"revoked_at":null});
        let valid = json!({"task":null,"grants":[read,write]});
        assert!(verify_worktree_grants(&valid, "repo", "child", &grants, false).is_ok());
        for (field, bad_value) in [
            ("actions", json!(["read"])),
            ("branch", json!("/task/")),
            ("issuer", json!("other-issuer")),
            ("recipient", json!("other-key")),
            ("delegable", json!(true)),
            ("revoked_at", json!(1)),
        ] {
            let mut bad = valid.clone();
            bad["grants"][1][field] = bad_value;
            assert!(
                verify_worktree_grants(&bad, "repo", "child", &grants, false).is_err(),
                "{field}"
            );
        }
    }

    fn options() -> Options {
        Options {
            debug: false,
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

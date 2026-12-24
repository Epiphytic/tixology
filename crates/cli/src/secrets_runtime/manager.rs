use super::{
    bundle::{Bundle, Envelope, MAX_SECRET, seal},
    managed::consumer::{exited, secure_artifact, terminate},
    supervision::{self, Supervision},
    *,
};
use nostr::{PublicKey, SecretKey, nips::nip44};
use oxrdf::{NamedOrBlankNode, Term};
use oxttl::TurtleParser;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::OpenOptions,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    process::{Command, Stdio},
    thread,
    time::Instant,
};

#[path = "delegated.rs"]
mod delegated;
use delegated::Revocation;

const NS: &str = "urn:tixology:secret-recipe:";
const MAX_ISSUANCES: usize = 1024;
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_REVOCATION_TIMEOUT: Duration = Duration::from_secs(40);

struct Recipe {
    version: String,
    recipients: BTreeSet<String>,
    provider: Provider,
    revoke: Option<Vec<String>>,
    idempotent: bool,
    preemptive: bool,
    scoped_recipient: bool,
}

enum Provider {
    Command(Vec<String>),
    File(PathBuf),
    Ciphertext(String),
    Delegated(Box<delegated::Helper>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderResult {
    bundle: Bundle,
    expires_at: Option<i64>,
    revoke_handle: Option<String>,
}

impl Drop for ProviderResult {
    fn drop(&mut self) {
        if let Some(handle) = &mut self.revoke_handle {
            use zeroize::Zeroize;
            handle.zeroize();
        }
    }
}

type Properties = BTreeMap<String, Vec<String>>;

fn invalid_recipe() -> CliError {
    input_error("invalid private secret recipe graph")
}

fn recipes(path: &Path) -> Output<(BTreeMap<String, Recipe>, [u8; 32])> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| input_error("could not open private secret recipe graph"))?;
    let metadata = file.metadata().map_err(|_| invalid_recipe())?;
    // SAFETY: geteuid has no preconditions and only reads the effective UID.
    if metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || !metadata.is_file()
    {
        return Err(input_error(
            "secret recipe graph must be an owner-only regular file",
        ));
    }
    let bytes = read_limited(file, MAX_BODY).map_err(|_| invalid_recipe())?;
    let mut subjects: HashMap<NamedOrBlankNode, Properties> = HashMap::new();
    for quad in TurtleParser::new().for_slice(&bytes) {
        let quad = quad.map_err(|_| invalid_recipe())?;
        let Some(property) = quad.predicate.as_str().strip_prefix(NS) else {
            return Err(invalid_recipe());
        };
        let Term::Literal(value) = quad.object else {
            return Err(invalid_recipe());
        };
        subjects
            .entry(quad.subject)
            .or_default()
            .entry(property.into())
            .or_default()
            .push(value.value().into());
    }
    let mut recipes = BTreeMap::new();
    for mut fields in subjects.into_values() {
        let reference = one(&mut fields, "reference")?.ok_or_else(invalid_recipe)?;
        let version = one(&mut fields, "version")?.ok_or_else(invalid_recipe)?;
        validate_id(&reference).map_err(|_| invalid_recipe())?;
        validate_id(&version).map_err(|_| invalid_recipe())?;
        let recipients: BTreeSet<String> = fields
            .remove("recipient")
            .ok_or_else(invalid_recipe)?
            .iter()
            .map(|recipient| {
                PublicKey::parse(recipient)
                    .map(|pubkey| pubkey.to_hex())
                    .map_err(|_| invalid_recipe())
            })
            .collect::<Output<_>>()?;
        let command = one(&mut fields, "command")?;
        let file = one(&mut fields, "file")?;
        let literal = one(&mut fields, "encryptedLiteral")?;
        let mut provider = match (command, file, literal) {
            (Some(command), None, None) => Provider::Command(invocation(&command)?),
            (None, Some(file), None) if Path::new(&file).is_absolute() => {
                Provider::File(file.into())
            }
            (None, None, Some(ciphertext)) if !ciphertext.is_empty() => {
                Provider::Ciphertext(ciphertext)
            }
            _ => return Err(invalid_recipe()),
        };
        let revoke = one(&mut fields, "revoke")?
            .map(|v| invocation(&v))
            .transpose()?;
        let idempotent = flag(&mut fields, "idempotent")?;
        let preemptive = flag(&mut fields, "preemptive")?;
        let scoped_recipient = flag(&mut fields, "scopedRecipient")?;
        if let Some(config) = one(&mut fields, "delegation")? {
            let Provider::Command(args) = provider else {
                return Err(invalid_recipe());
            };
            if !scoped_recipient || preemptive || idempotent || revoke.is_some() {
                return Err(invalid_recipe());
            }
            provider = Provider::Delegated(Box::new(delegated::Helper::configured(args, &config)?));
        }
        if !fields.is_empty()
            || recipients.is_empty()
            || recipes
                .insert(
                    reference,
                    Recipe {
                        version,
                        recipients,
                        provider,
                        revoke,
                        idempotent,
                        preemptive,
                        scoped_recipient,
                    },
                )
                .is_some()
        {
            return Err(invalid_recipe());
        }
    }
    if recipes
        .values()
        .any(|recipe| matches!(recipe.provider, Provider::Delegated(_)))
    {
        secure_artifact(path, false).map_err(|_| invalid_recipe())?;
    }
    Ok((recipes, Sha256::digest(bytes.as_slice()).into()))
}

fn one(fields: &mut Properties, key: &str) -> Output<Option<String>> {
    match fields.remove(key) {
        None => Ok(None),
        Some(mut values) if values.len() == 1 => Ok(values.pop()),
        _ => Err(invalid_recipe()),
    }
}

fn flag(fields: &mut Properties, key: &str) -> Output<bool> {
    match one(fields, key)?.as_deref() {
        Some("true") => Ok(true),
        None | Some("false") => Ok(false),
        _ => Err(invalid_recipe()),
    }
}

fn invocation(value: &str) -> Output<Vec<String>> {
    let arguments: Vec<String> = serde_json::from_str(value).map_err(|_| invalid_recipe())?;
    if !arguments
        .first()
        .is_some_and(|program| Path::new(program).is_absolute())
        || arguments.iter().any(|argument| argument.contains('\0'))
    {
        return Err(invalid_recipe());
    }
    Ok(arguments)
}

fn read_limited(source: impl Read, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    source.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("secret input exceeds size limit"));
    }
    Ok(bytes)
}

fn command(invocation: &[String], operation: &str) -> Command {
    let mut command = Command::new(&invocation[0]);
    command
        .args(&invocation[1..])
        .env_clear()
        .env("TIX_SECRET_OPERATION_ID", operation)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    for key in ["HOME", "PATH"] {
        if let Some(value) = env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

fn provider_deadline(expires_at: Option<i64>) -> Instant {
    let limit = expires_at.map_or(PROVIDER_TIMEOUT, |expiry| {
        Duration::from_secs(expiry.saturating_sub(now().unwrap_or(i64::MAX)).max(0) as u64)
    });
    Instant::now() + PROVIDER_TIMEOUT.min(limit)
}

fn stop(child: &mut std::process::Child, isolated: bool) {
    if isolated {
        terminate(child);
    } else {
        let _ = child.kill();
    }
    let _ = child.wait();
}

fn wait_until(mut child: std::process::Child, deadline: Instant, isolated: bool) -> io::Result<()> {
    let result = loop {
        if Instant::now() >= deadline {
            break Err(io::Error::other("secret provider timed out"));
        }
        if isolated {
            match exited(child.id() as libc::pid_t) {
                Ok(false) => (),
                Ok(true) => {
                    terminate(&child);
                    break child.wait();
                }
                Err(error) => break Err(error),
            }
        } else {
            match child.try_wait() {
                Ok(None) => (),
                Ok(Some(status)) => break Ok(status),
                Err(error) => break Err(error),
            }
        }
        thread::sleep(Duration::from_millis(10));
    };
    if result.is_err() {
        stop(&mut child, isolated);
    }
    if result?.success() {
        Ok(())
    } else {
        Err(io::Error::other("secret provider failed"))
    }
}

fn wait(child: std::process::Child) -> io::Result<()> {
    wait_until(child, provider_deadline(None), false)
}

fn provider_output(
    mut child: std::process::Child,
    expires_at: Option<i64>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let isolated = expires_at.is_some();
    let deadline = provider_deadline(expires_at);
    let mut stdout = child.stdout.take().expect("piped provider output");
    // SAFETY: stdout is an owned live pipe; changing its status flags requires no pointer.
    if unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        let error = io::Error::last_os_error();
        stop(&mut child, isolated);
        return Err(error);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SECRET));
    let mut block = Zeroizing::new([0_u8; 4096]);
    let result = loop {
        match stdout.read(block.as_mut()) {
            Ok(0) => break Ok(()),
            Ok(count) if bytes.len() + count <= MAX_SECRET => {
                bytes.extend_from_slice(&block[..count])
            }
            Ok(_) => {
                break Err(io::Error::other(
                    "secret provider output exceeds size limit",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => break Err(error),
        }
        if Instant::now() >= deadline {
            break Err(io::Error::other("secret provider timed out"));
        }
    };
    if let Err(error) = result {
        stop(&mut child, isolated);
        return Err(error);
    }
    wait_until(child, deadline, isolated)?;
    Ok(bytes)
}

impl Recipe {
    fn issue(&self, target: &Target<'_>, operation: &str) -> Output<ProviderResult> {
        let unavailable = || failure("secret provider unavailable");
        let bytes = match &self.provider {
            Provider::File(file) => {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(file)
                    .map_err(|_| unavailable())?;
                if !file.metadata().map_err(|_| unavailable())?.is_file() {
                    return Err(unavailable());
                }
                read_limited(file, MAX_SECRET).map_err(|_| unavailable())?
            }
            Provider::Ciphertext(ciphertext) => {
                let key =
                    SecretKey::from_hex(target.native_secret()?).map_err(|_| unavailable())?;
                let recipient = PublicKey::from_hex(&target.key).map_err(|_| unavailable())?;
                Zeroizing::new(
                    nip44::decrypt_to_bytes(&key, &recipient, ciphertext)
                        .map_err(|_| unavailable())?,
                )
            }
            Provider::Command(invocation) => {
                let child = command(invocation, operation)
                    .spawn()
                    .map_err(|_| unavailable())?;
                provider_output(child, None).map_err(|_| unavailable())?
            }
            Provider::Delegated(_) => return Err(unavailable()),
        };
        let output: ProviderResult = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
        if !output.bundle.valid()
            || output
                .revoke_handle
                .as_ref()
                .is_some_and(|handle| handle.len() > 1024)
        {
            return Err(unavailable());
        }
        Ok(output)
    }

    fn revoke(&self, handle: Option<&str>, operation: &str) -> Revocation {
        if let Provider::Delegated(helper) = &self.provider {
            let result = handle.map_or(Revocation::Complete, |_| {
                helper.revoke(operation, &self.version)
            });
            if result == Revocation::Uncertain {
                audit("revoke_failed", operation, &self.version);
            }
            return result;
        }
        let (Some(invocation), Some(handle)) = (&self.revoke, handle) else {
            return Revocation::Complete;
        };
        let result = (|| -> io::Result<()> {
            let mut child = command(invocation, operation)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .spawn()?;
            let written = child
                .stdin
                .take()
                .expect("piped revocation input")
                .write_all(handle.as_bytes());
            let result = wait(child);
            written.and(result)
        })();
        if result.is_err() {
            audit("revoke_failed", operation, &self.version);
        }
        Revocation::Complete
    }
}

pub(super) fn managed_recipients(path: &Path) -> Output<BTreeMap<String, BTreeSet<String>>> {
    let (recipes, _) = recipes(path)?;
    Ok(recipes
        .into_iter()
        .filter_map(|(reference, recipe)| {
            recipe
                .scoped_recipient
                .then_some((reference, recipe.recipients))
        })
        .collect())
}

#[derive(Deserialize)]
struct LedgerState {
    state: String,
}

struct Issued {
    frame: SecretFrame,
    expires_at: i64,
    revoke_handle: Option<Zeroizing<String>>,
    operation: String,
}

fn audit(status: &str, id: &str, version: &str) {
    // Identifiers and version have passed validate_id; never emit a provider or transport error.
    eprintln!(
        "{}",
        json!({
            "outcome":status, "request_id":id, "recipe_version":version, "at":now().ok(),
        })
    );
}

fn outcome(target: &Target<'_>, binding: &SecretBinding, version: &str, status: &str) {
    let _: Output<LedgerState> = target.post(
        "/secrets/outcome",
        json!({
            "binding":binding, "recipe_version":version, "outcome":status,
        }),
    );
    audit(status, &binding.request_id, version);
}

fn issue(
    target: &Target<'_>,
    frame: SecretFrame,
    recipes: &BTreeMap<String, Recipe>,
    issued: &mut HashMap<String, Issued>,
) -> Output<Option<SecretFrame>> {
    let SecretFrame::Request { binding, .. } = &frame else {
        return Ok(None);
    };
    if binding.manager != target.key
        || binding.deployment != target.deployment
        || validate_id(&binding.request_id).is_err()
        || frame.verify(now()?).is_err()
    {
        return Ok(None);
    }
    let Some(recipe) = recipes.get(&binding.reference) else {
        outcome(target, binding, "missing", "unavailable");
        return Ok(None);
    };
    if recipe.scoped_recipient != binding.recipient.is_some()
        || !recipe.recipients.contains(&binding.worker)
        || (binding.request_id.starts_with("preemptive-") && !recipe.preemptive)
    {
        outcome(target, binding, &recipe.version, "denied");
        return Ok(None);
    }
    let deadline = target.check_manager(binding)?.min(binding.expires_at);
    let delegated = matches!(recipe.provider, Provider::Delegated(_));
    if let Some(cached) = issued.get(&binding.request_id) {
        if delegated {
            return Ok(None);
        }
        if cached.frame.binding() == binding && cached.expires_at > now()? {
            return Ok(Some(cached.frame.clone()));
        }
        return Ok(None);
    }
    if issued.len() >= MAX_ISSUANCES {
        outcome(target, binding, &recipe.version, "unavailable");
        return Ok(None);
    }
    let response: LedgerState = target.post(
        "/secrets/begin",
        json!({
            "binding": binding, "recipe_version": recipe.version,
        }),
    )?;
    match response.state.as_str() {
        "started" => (),
        "pending" | "delivered" if recipe.idempotent => (),
        "pending" => {
            outcome(target, binding, &recipe.version, "uncertain");
            return Ok(None);
        }
        "delivered" => {
            audit("unavailable", &binding.request_id, &recipe.version);
            return Ok(None);
        }
        _ => return Ok(None),
    }
    let operation = hex::encode(Sha256::digest(
        serde_json::to_vec(&(binding, &recipe.version)).map_err(failure)?,
    ));
    let result = match &recipe.provider {
        Provider::Delegated(helper) => helper.issue(&operation, deadline).map_err(|error| {
            if error == delegated::RunFailure::Uncertain {
                "uncertain"
            } else {
                "unavailable"
            }
        }),
        provider => recipe.issue(target, &operation).map_err(|_| {
            if matches!(provider, Provider::Command(_)) {
                "uncertain"
            } else {
                "unavailable"
            }
        }),
    };
    let mut result = match result {
        Ok(result) => result,
        Err(status) => {
            outcome(target, binding, &recipe.version, status);
            return Ok(None);
        }
    };
    let encrypted = (|| -> Output<(SecretFrame, i64)> {
        if recipe.scoped_recipient && !matches!(result.bundle, Bundle::Value { .. }) {
            return Err(failure("scoped secret delivery requires a value bundle"));
        }
        let expires_at = result.expires_at.unwrap_or(binding.expires_at);
        if expires_at.min(target.check_manager(binding)?) <= now()? {
            return Err(failure("provider result expired"));
        }
        let plain = Envelope {
            binding: binding.clone(),
            recipe_version: recipe.version.clone(),
            expires_at,
            one_time: delegated,
            bundle: std::mem::replace(
                &mut result.bundle,
                Bundle::Value {
                    value: String::new(),
                },
            ),
        };
        let ciphertext = seal(target, &plain)?;
        let event = target.sign(binding, &ciphertext)?;
        Ok((
            SecretFrame::Delivery {
                binding: binding.clone(),
                event,
                recipe_version: recipe.version.clone(),
            },
            expires_at.min(binding.expires_at),
        ))
    })();
    match encrypted {
        Ok((frame, expires_at)) => {
            issued.insert(
                binding.request_id.clone(),
                Issued {
                    frame: frame.clone(),
                    expires_at,
                    revoke_handle: result.revoke_handle.take().map(Zeroizing::new),
                    operation,
                },
            );
            audit("encrypted", &binding.request_id, &recipe.version);
            Ok(Some(frame))
        }
        Err(error) => {
            if let Some(handle) = result.revoke_handle.as_deref() {
                let time = now().unwrap_or(i64::MIN);
                let shared_live = issued.values().any(|current| {
                    current.expires_at > time
                        && current.revoke_handle.as_deref().map(String::as_str) == Some(handle)
                });
                if !shared_live && recipe.revoke(Some(handle), &operation) == Revocation::Deferred {
                    audit("revoke_deferred", &operation, &recipe.version);
                    issued.insert(
                        binding.request_id.clone(),
                        Issued {
                            frame: frame.clone(),
                            expires_at: i64::MIN,
                            revoke_handle: result.revoke_handle.take().map(Zeroizing::new),
                            operation,
                        },
                    );
                }
            }
            outcome(target, binding, &recipe.version, "unavailable");
            Err(error)
        }
    }
}

fn distinct_handles(loser: Option<&str>, winner: Option<&str>) -> bool {
    matches!((loser, winner), (Some(loser), Some(winner))
        if !loser.is_empty() && !winner.is_empty() && loser != winner)
}

fn prune(
    target: &Target<'_>,
    recipes: &BTreeMap<String, Recipe>,
    issued: &mut HashMap<String, Issued>,
    time: i64,
) {
    let mut retired = BTreeSet::new();
    for (id, current) in issued.iter() {
        let binding = current.frame.binding();
        let expired = current.expires_at <= time;
        let Some(handle) = current.revoke_handle.as_ref() else {
            if expired {
                retired.insert(id.clone());
            }
            continue;
        };
        let retire = if expired {
            true
        } else {
            match target.check_authority(binding, true) {
                Err(AuthorityFailure::Denied | AuthorityFailure::Ineligible) => true,
                Err(AuthorityFailure::Unavailable) => false,
                Ok(authority) => authority
                    .discarded_for
                    .and_then(|winner| issued.get(&winner))
                    .is_some_and(|winner| {
                        same_issuance_scope(binding, winner.frame.binding())
                            && distinct_handles(
                                Some(handle.as_str()),
                                winner.revoke_handle.as_ref().map(|handle| handle.as_str()),
                            )
                    }),
            }
        };
        if retire {
            retired.insert(id.clone());
        }
    }
    let mut deferred = Vec::new();
    for current in revocations(issued, &retired, time) {
        let binding = current.frame.binding();
        if let Some(recipe) = recipes.get(&binding.reference)
            && recipe.revoke(
                current.revoke_handle.as_ref().map(|handle| handle.as_str()),
                &current.operation,
            ) == Revocation::Deferred
        {
            if current.expires_at != i64::MIN {
                audit("revoke_deferred", &current.operation, &recipe.version);
            }
            deferred.push(binding.request_id.clone());
        }
    }
    for id in deferred {
        retired.remove(&id);
        if let Some(current) = issued.get_mut(&id) {
            current.expires_at = i64::MIN;
        }
    }
    for id in retired {
        issued.remove(&id);
    }
}

fn revocations<'a>(
    issued: &'a HashMap<String, Issued>,
    retired: &BTreeSet<String>,
    time: i64,
) -> Vec<&'a Issued> {
    let active_handles: BTreeSet<_> = issued
        .iter()
        .filter(|(id, current)| !retired.contains(*id) && current.expires_at > time)
        .filter_map(|(_, current)| current.revoke_handle.as_ref().map(|handle| handle.as_str()))
        .collect();
    let mut queued = BTreeSet::new();
    retired
        .iter()
        .filter_map(|id| issued.get(id))
        .filter(|current| {
            current.revoke_handle.as_ref().is_some_and(|handle| {
                let binding = current.frame.binding();
                !active_handles.contains(handle.as_str())
                    && queued.insert((binding.reference.as_str(), handle.as_str()))
            })
        })
        .collect()
}

pub(super) fn serve(target: &Target<'_>, path: &Path) -> Output<()> {
    let (recipes, _) = recipes(path)?;
    if recipes
        .values()
        .any(|recipe| matches!(recipe.provider, Provider::Delegated(_)))
    {
        return Err(input_error(
            "delegated credentials require supervised scoped delivery",
        ));
    }
    let _guard = supervision::lock_legacy(target)?;
    serve_relay(target, &recipes, None)
}

pub(super) fn supervise(target: &Target<'_>, checkouts: &Path, path: Option<&Path>) -> Output<()> {
    let checkouts = supervision::configuration(checkouts)?;
    if checkouts.is_empty() {
        return supervision::print_status("not_required");
    }
    let path = path.ok_or_else(|| input_error("supply --recipes to serve configured checkouts"))?;
    let (mut recipes, recipe_digest) = recipes(path)?;
    let mut recipients = BTreeMap::new();
    let mut scoped = BTreeMap::new();
    for checkout in &checkouts {
        let recipe = recipes.get(&checkout.reference).ok_or_else(|| {
            input_error(format!("missing private recipe for {}", checkout.reference))
        })?;
        recipients.insert(checkout.reference.clone(), recipe.recipients.clone());
        if recipe.scoped_recipient {
            scoped.insert(checkout.reference.clone(), recipe.preemptive);
        }
    }
    let _signals = crate::session::SignalHandler::install()?;
    let check_reconciled = |recipients: &BTreeMap<String, BTreeSet<String>>| {
        for reference in recipients.keys() {
            if let Some(Recipe {
                provider: Provider::Delegated(helper),
                ..
            }) = recipes.get_mut(reference)
            {
                helper.start_owner()?;
            }
        }
        Ok(())
    };
    let Some(mut managed) = Supervision::start(
        target,
        checkouts,
        recipe_digest,
        recipients,
        scoped,
        check_reconciled,
    )?
    else {
        return Ok(());
    };
    let running = serve_relay(target, &recipes, Some(&mut managed));
    managed.finish(target)?;
    running
}

fn serve_relay(
    target: &Target<'_>,
    recipes: &BTreeMap<String, Recipe>,
    mut managed: Option<&mut Supervision>,
) -> Output<()> {
    let mut issued = HashMap::new();
    let result = relay_loop(target, recipes, managed.as_deref_mut(), &mut issued);
    let disconnected = managed.map_or(Ok(()), Supervision::disconnected);
    revoke_on_shutdown(
        recipes,
        &issued,
        Instant::now() + SHUTDOWN_REVOCATION_TIMEOUT,
    );
    result.and(disconnected)
}

fn revoke_on_shutdown(
    recipes: &BTreeMap<String, Recipe>,
    issued: &HashMap<String, Issued>,
    deadline: Instant,
) {
    let mut pending: Vec<_> = issued
        .values()
        .filter_map(|current| {
            let recipe = recipes.get(&current.frame.binding().reference)?;
            let Provider::Delegated(helper) = &recipe.provider else {
                return None;
            };
            current.revoke_handle.as_ref()?;
            Some((
                helper,
                &recipe.version,
                &current.operation,
                current.expires_at == i64::MIN,
            ))
        })
        .collect();
    while !pending.is_empty() && Instant::now() < deadline {
        pending.retain_mut(|(helper, version, operation, logged)| {
            if Instant::now() >= deadline {
                return true;
            }
            match helper.revoke_until(operation, version, deadline) {
                Revocation::Complete => false,
                Revocation::Deferred => {
                    if !*logged {
                        audit("revoke_deferred", operation, version);
                        *logged = true;
                    }
                    true
                }
                Revocation::Uncertain => {
                    audit("revoke_failed", operation, version);
                    false
                }
            }
        });
        if !pending.is_empty() {
            thread::sleep(
                Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }
    for (_, version, operation, _) in pending {
        audit("revoke_shutdown_unresolved", operation, version);
    }
}

fn relay_loop(
    target: &Target<'_>,
    recipes: &BTreeMap<String, Recipe>,
    mut managed: Option<&mut Supervision>,
    issued: &mut HashMap<String, Issued>,
) -> Output<()> {
    let mut last_sweep = now()?;
    let mut retry_until = Instant::now() + Duration::from_secs(10);
    let mut announced = false;
    loop {
        if let Some(control) = managed.as_deref_mut() {
            if crate::session::SignalHandler::interrupted() {
                return Ok(());
            }
            control.renew_due(target, now()?)?;
        }
        if let Ok(mut socket) = target.connect() {
            let mut last_pong = Instant::now();
            let mut pending_probe = None;
            if let Some(control) = managed.as_deref_mut() {
                control.ready(now()?)?;
                if !announced {
                    supervision::print_status("ready")?;
                    announced = true;
                }
            }
            loop {
                if let Some(control) = managed.as_deref_mut() {
                    if crate::session::SignalHandler::interrupted() {
                        return Ok(());
                    }
                    if last_pong.elapsed() >= supervision::PROBE_TIMEOUT {
                        break;
                    }
                    control.renew_due(target, now()?)?;
                    if pending_probe.is_none() && last_pong.elapsed() >= supervision::PROBE_INTERVAL
                    {
                        let token = random_id()?;
                        if socket.send(Message::Ping(token.clone().into())).is_err() {
                            break;
                        }
                        pending_probe = Some(token);
                    }
                }
                let Ok(message) = receive(&mut socket) else {
                    break;
                };
                let current = now()?;
                if current - last_sweep >= 5 {
                    prune(target, recipes, issued, current);
                    last_sweep = current;
                }
                match message {
                    Incoming::Pong(bytes) => {
                        if let Some(control) = managed.as_deref_mut()
                            && pending_probe
                                .as_ref()
                                .is_some_and(|token: &String| token.as_bytes() == bytes)
                        {
                            last_pong = Instant::now();
                            pending_probe = None;
                            control.ready(current)?;
                        }
                    }
                    Incoming::Frame(frame) => {
                        if let Some(control) = managed.as_deref()
                            && !control.serves(frame.binding())
                        {
                            continue;
                        }
                        if let Ok(Some(delivery)) = issue(target, *frame, recipes, issued)
                            && transmit(&mut socket, &delivery).is_err()
                        {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(control) = managed.as_deref_mut() {
                control.disconnected()?;
                retry_until = Instant::now() + Duration::from_secs(10);
            }
        }
        if managed.is_some() && Instant::now() >= retry_until {
            return Err(failure(
                "secret relay is unavailable; check the manager connection and designation",
            ));
        }
        let current = now()?;
        if current - last_sweep >= 5 {
            prune(target, recipes, issued, current);
            last_sweep = current;
        }
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
pub(super) fn rerun_as_unprivileged() -> bool {
    use std::os::unix::{
        fs::{PermissionsExt, chown},
        process::CommandExt,
    };

    // SAFETY: geteuid has no preconditions or side effects.
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }

    let home = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let executable = home.path().join("test");
    std::fs::copy(env::current_exe().unwrap(), &executable).unwrap();

    // An explicit numeric identity works on runners without a nobody account.
    let unprivileged = 65534;
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
    chown(home.path(), Some(unprivileged), Some(unprivileged)).unwrap();
    let thread = thread::current();
    let test = thread.name().expect("libtest names its test threads");
    let output = Command::new(executable)
        .args(["--exact", test])
        .current_dir(home.path())
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .uid(unprivileged)
        .gid(unprivileged)
        .output()
        .unwrap();

    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("test result: ok. 1 passed;"),
        "unprivileged test {test} exited with {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegated_recipe_requires_consent_pin_and_explicit_provider_allowlist() {
        if rerun_as_unprivileged() {
            return;
        }
        let private = tempfile::Builder::new()
            .permissions(
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .tempdir_in("/tmp")
            .unwrap();
        let root = private.path().canonicalize().unwrap();
        let allowlist = root.join("allowed.json");
        let providers = br#"{"version":1,"providers":["fixture"]}"#;
        let write_private = |path: &Path, bytes: &[u8]| {
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        };
        write_private(&allowlist, providers);
        let path = root.join("recipes.ttl");
        let recipient = tixology_identity::public_key(&"02".repeat(32)).unwrap();
        let program = "/usr/bin/true";
        let argv = json!([program]);
        let config = json!({
            "consent":true, "provider":"fixture", "account":"sample",
            "allowlist":allowlist, "allowlist_sha256":hex::encode(Sha256::digest(providers)),
            "state_directory":root, "argv_sha256":hex::encode(Sha256::digest(argv.to_string())),
            "sha256":hex::encode(Sha256::digest(std::fs::read(program).unwrap()))
        });
        let create = |value: &Value, scoped| {
            let graph = format!(
                "@prefix r: <urn:tixology:secret-recipe:> . <urn:fixture> r:reference \"fixture\" ; r:version \"v1\" ; r:recipient \"{recipient}\" ; r:command '{argv}' ; r:scopedRecipient \"{scoped}\" ; r:delegation '{value}' ."
            );
            write_private(&path, graph.as_bytes());
            recipes(&path)
        };
        let _ = create(&config, true).unwrap();
        assert!(create(&config, false).is_err());
        for (key, value) in [
            ("consent", json!(false)),
            ("provider", json!("not-allowed")),
            ("argv_sha256", json!("0".repeat(64))),
            ("allowlist_sha256", json!("0".repeat(64))),
        ] {
            let mut invalid = config.clone();
            invalid[key] = value;
            assert!(create(&invalid, true).is_err());
        }
    }

    #[test]
    fn failed_issuance_revokes_only_an_unshared_provider_handle() {
        use std::{io::BufRead, net::TcpListener};
        for (failed_handle, should_revoke) in [("shared", false), ("distinct", true)] {
            let directory =
                env::temp_dir().join(format!("tix-issue-test-{}", random_id().unwrap()));
            std::fs::create_dir(&directory).unwrap();
            let provider = directory.join("credential.json");
            let revoked = directory.join("revoked");
            std::fs::write(
                &provider,
                json!({
                    "bundle": {"value": "fixture"}, "revoke_handle": failed_handle,
                })
                .to_string(),
            )
            .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let time = now().unwrap();
            let server = thread::spawn(move || {
                for (status, body) in [
                    ("200 OK", json!({"expires_at": time + 60})),
                    ("200 OK", json!({"state": "started"})),
                    ("403 Forbidden", json!({})),
                    ("200 OK", json!({"state": "unavailable"})),
                ] {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = io::BufReader::new(&stream);
                    let mut length: usize = 0;
                    loop {
                        let mut line = String::new();
                        assert_ne!(request.read_line(&mut line).unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                        if let Some(value) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            length = value.trim().parse().unwrap();
                        }
                    }
                    request.read_exact(&mut vec![0_u8; length]).unwrap();
                    let body = body.to_string();
                    write!(stream, "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                }
            });
            let credentials = Credentials::Nostr(Zeroizing::new("01".repeat(32)));
            let target = Target::new(&origin, "p", &credentials).unwrap();
            let binding = SecretBinding {
                deployment: target.deployment.clone(),
                ticket: "t".into(),
                worker: target.key.clone(),
                lease_generation: "g".into(),
                reference: "deploy".into(),
                manager: target.key.clone(),
                checkout_generation: "c".into(),
                request_id: "failed".into(),
                expires_at: time + 60,
                recipient: None,
            };
            let request = |binding: SecretBinding| {
                let event = target.sign(&binding, "").unwrap();
                SecretFrame::Request { binding, event }
            };
            let mut live = binding.clone();
            live.request_id = "live".into();
            let mut issued = HashMap::from([(
                "live".into(),
                Issued {
                    frame: request(live),
                    expires_at: time + 60,
                    revoke_handle: Some(Zeroizing::new("shared".into())),
                    operation: "live".into(),
                },
            )]);
            let recipes = BTreeMap::from([(
                "deploy".into(),
                Recipe {
                    version: "v1".into(),
                    recipients: BTreeSet::from([target.key.clone()]),
                    provider: Provider::File(provider),
                    revoke: Some(vec![
                        "/usr/bin/touch".into(),
                        revoked.to_str().unwrap().into(),
                    ]),
                    idempotent: false,
                    preemptive: false,
                    scoped_recipient: false,
                },
            )]);
            assert!(issue(&target, request(binding), &recipes, &mut issued).is_err());
            server.join().unwrap();
            let was_revoked = revoked.exists();
            std::fs::remove_dir_all(directory).unwrap();
            assert_eq!(was_revoked, should_revoke);
        }
    }

    #[test]
    fn retiring_all_issuances_revokes_their_shared_provider_handle_once() {
        let credentials = Credentials::Nostr(Zeroizing::new("01".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "p", &credentials).unwrap();
        let time = now().unwrap();
        let mut issued = HashMap::new();
        for request_id in ["a", "b"] {
            let binding = SecretBinding {
                deployment: target.deployment.clone(),
                ticket: "t".into(),
                worker: target.key.clone(),
                lease_generation: "g".into(),
                reference: "deploy".into(),
                manager: target.key.clone(),
                checkout_generation: "c".into(),
                request_id: request_id.into(),
                expires_at: time + 60,
                recipient: None,
            };
            let event = target.sign(&binding, "").unwrap();
            issued.insert(
                request_id.into(),
                Issued {
                    frame: SecretFrame::Request { binding, event },
                    expires_at: time + 60,
                    revoke_handle: Some(Zeroizing::new("same".into())),
                    operation: request_id.into(),
                },
            );
        }
        let one = BTreeSet::from(["a".into()]);
        assert!(revocations(&issued, &one, time).is_empty());
        let both = BTreeSet::from(["a".into(), "b".into()]);
        assert_eq!(revocations(&issued, &both, time).len(), 1);
    }

    #[test]
    fn discard_revokes_a_distinct_handle_only() {
        assert!(!distinct_handles(Some("same"), Some("same")));
        assert!(!distinct_handles(Some("left"), None));
        assert!(!distinct_handles(None, Some("right")));
        assert!(!distinct_handles(Some("left"), Some("")));
        assert!(distinct_handles(Some("left"), Some("right")));
    }
}

use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};
use tempfile::NamedTempFile;

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    origin: String,
    project: String,
    ticket: String,
    request: ClaimRequest,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ClaimRequest {
    lease_seconds: u64,
    exact: Exact,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worker_selection: Option<tixology::execution_capabilities::WorkerSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    execution_brief: Option<execution_brief::Format>,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Exact {
    operation_id: String,
    path: String,
    signer: String,
    grant: String,
    version: u64,
    previous_generation: PreviousGeneration,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(untagged)]
enum PreviousGeneration {
    Known(String),
    Absent(()),
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    origin: String,
    project: String,
    ticket: String,
    signer: String,
    claim: String,
    generation: String,
}

fn sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn read_private<T: serde::de::DeserializeOwned>(path: &Path) -> Output<Option<T>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(input_error("cannot open exact claim state file")),
    };
    let info = file.metadata().map_err(input_error)?;
    if !info.is_file() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
        return Err(input_error(
            "exact claim state file must be private and user-owned",
        ));
    }
    if info.len() > MAX_BODY as u64 {
        return Err(input_error("exact claim state file exceeds its size limit"));
    }
    serde_json::from_reader(file.take(MAX_BODY as u64 + 1))
        .map(Some)
        .map_err(|_| input_error("invalid exact claim state file"))
}

// Publish without replacing evidence left by a concurrent or interrupted command.
fn persist<T>(directory: &File, path: &Path, value: &T, label: &str) -> Output<()>
where
    T: serde::de::DeserializeOwned + PartialEq + Serialize,
{
    if read_private::<T>(path)?.is_none() {
        let mut pending = NamedTempFile::new_in(path.parent().unwrap()).map_err(failure)?;
        serde_json::to_writer(&mut pending, value).map_err(failure)?;
        pending.as_file().sync_all().map_err(failure)?;
        match pending.persist_noclobber(path) {
            Ok(_) => (),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(failure(error.error)),
        }
    }
    if read_private::<T>(path)?.as_ref() != Some(value) {
        return Err(input_error(format!("existing exact claim {label} differs")));
    }
    directory.sync_all().map_err(failure)
}

pub(super) fn bind(
    client: &Client<'_>,
    source: &Path,
    state_dir: &Path,
    request_brief: bool,
) -> Output<Value> {
    if env::var_os("TIXOLOGY_TURN_BINDING").is_some() {
        return Err(input_error(
            "start exact claim recovery in an unbound signing session",
        ));
    }
    let mut operation: Operation =
        serde_json::from_slice(&read_input(source).map_err(input_error)?)
            .map_err(|_| input_error("invalid exact claim operation"))?;
    let exact = &operation.request.exact;
    validate_id(&operation.ticket).map_err(input_error)?;
    validate_id(&exact.grant).map_err(input_error)?;
    validate_path(&exact.path).map_err(input_error)?;
    if operation.origin != client.origin || operation.project != client.project {
        return Err(input_error(
            "exact claim operation belongs to another project or origin",
        ));
    }
    let signer = client
        .credentials
        .working_principal(client.project)
        .map_err(input_error)?;
    if signer != exact.signer {
        return Err(input_error(
            "exact claim signer does not match the signing session",
        ));
    }
    if !exact.path.starts_with("/task/")
        || !sha256(&exact.operation_id)
        || matches!(&exact.previous_generation, PreviousGeneration::Known(prior) if !sha256(prior))
        || !(1..=9_007_199_254_740_991).contains(&exact.version)
        || !(1..=3600).contains(&operation.request.lease_seconds)
    {
        return Err(input_error("invalid exact claim checkpoint"));
    }
    session::check_managed(client.origin, client.project, client.credentials)?;

    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(state_dir)
        .map_err(input_error)?;
    let info = directory.metadata().map_err(input_error)?;
    if !state_dir.is_absolute()
        || fs::canonicalize(state_dir).map_err(input_error)? != state_dir
        || !info.is_dir()
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & 0o077 != 0
    {
        return Err(input_error(
            "exact claim state requires a canonical private user-owned directory",
        ));
    }
    let journal = state_dir.join("operation.json");
    let path = state_dir.join("binding.json");
    if let Some(previous) = read_private::<Operation>(&journal)? {
        if operation.request.execution_brief.is_some()
            && operation.request.execution_brief != previous.request.execution_brief
        {
            return Err(input_error(
                "retained exact claim uses a different execution brief format",
            ));
        }
        // Reuse the exact wire request chosen before the initial acquisition.
        operation.request.execution_brief = previous.request.execution_brief;
    } else {
        if fs::symlink_metadata(&path).is_ok() {
            return Err(input_error("existing binding has no exact claim operation"));
        }
        let supported = client
            .intake_protocols(request_brief || operation.request.execution_brief.is_some())?
            .brief;
        if operation.request.execution_brief.is_some() && !supported {
            return Err(input_error(
                "the service does not support the exact operation's execution brief",
            ));
        }
        if supported {
            operation.request.execution_brief = Some(execution_brief::Format::V1);
        }
    }
    persist(&directory, &journal, &operation, "operation")?;
    let exact = &operation.request.exact;
    let brief = operation.request.execution_brief.is_some();

    let route = format!("/tasks/{}", operation.ticket);
    let existing: Option<Binding> = read_private(&path)?;
    if let Some(bound) = &existing {
        if bound.origin != operation.origin
            || bound.project != operation.project
            || bound.ticket != operation.ticket
            || bound.signer != signer
            || !sha256(&bound.claim)
            || !sha256(&bound.generation)
        {
            return Err(input_error(
                "existing binding differs from the exact claim operation",
            ));
        }
        // A retained binding may only recover an already active lease. The
        // signed enrollment read checks the owner, reference, generation and grant.
        let enrollment = format!(
            "{route}/claim-enrollment?grant={}&generation={}&claim_id={}",
            exact.grant, bound.generation, bound.claim
        );
        let enrollment = client
            .query(Request::new(Method::GET, enrollment, None))
            .map_err(|_| input_error("cannot verify the retained exact claim binding"))?;
        if enrollment["task_id"] != bound.ticket
            || enrollment["claim_id"] != bound.claim
            || enrollment["generation"] != bound.generation
            || enrollment["grant"]["recipient"] != bound.signer
        {
            return Err(input_error(
                "claim enrollment differs from the retained binding",
            ));
        }
    }

    let mut receipt = client
        .query_with(
            Request::post(
                format!("{route}/claim"),
                serde_json::to_value(&operation.request).map_err(input_error)?,
            ),
            claim_decoder(brief),
        )
        .map_err(|(code, _)| {
            if code == 3 {
                unknown_outcome("retry claim-exact with the retained operation")
            } else {
                (code, "exact claim request failed".into())
            }
        })?;
    let Some(Value::String(token)) = receipt.as_object_mut().and_then(|row| row.remove("token"))
    else {
        return Err(unknown_outcome("exact claim returned an invalid receipt"));
    };
    let token = Zeroizing::new(token);
    let valid_receipt = || {
        let claim = receipt["claim_id"].as_str()?;
        let generation = receipt["generation"].as_str()?;
        let expires = receipt["expires_at"].as_i64().filter(|value| *value > 0)?;
        let revision = receipt["revision"].as_u64().filter(|value| *value > 0)?;
        if receipt["task"]["id"] != operation.ticket
            || receipt["task"]["path"] != exact.path
            || receipt["claim_grant_id"] != exact.grant
            || !sha256(generation)
            || !sha256(&token)
            || claim != hex::encode(Sha256::digest(token.as_bytes()))
        {
            return None;
        }
        Some((claim, generation, expires, revision))
    };
    let (claim, generation, expires, revision) = valid_receipt()
        .ok_or_else(|| unknown_outcome("exact claim returned an invalid receipt"))?;
    let bound = Binding {
        origin: operation.origin,
        project: operation.project,
        ticket: operation.ticket,
        signer,
        claim: claim.to_owned(),
        generation: generation.to_owned(),
    };
    if existing.as_ref().is_some_and(|previous| *previous != bound) {
        return Err(unknown_outcome(
            "exact claim receipt differs from the retained binding",
        ));
    }
    lifecycle::lease(
        &bound.origin,
        &bound.project,
        claim,
        &token,
        &bound.signer,
        expires,
    )
    .and_then(|()| persist(&directory, &path, &bound, "binding"))
    .map_err(|_| {
        unknown_outcome(
            "local exact claim binding is incomplete; retry with the retained operation",
        )
    })?;
    execution_trace::task_context(&bound.ticket, Some(claim), Some(revision));
    let mut result = json!({
        "task": {"id":bound.ticket,"path":exact.path},
        "claim_id":claim,"generation":generation,"claim_grant_id":exact.grant,
        "expires_at":expires,"revision":revision,
    });
    if brief {
        execution_brief::check(
            &receipt["execution_brief"],
            &bound.project,
            &bound.ticket,
            &receipt["generation"],
            &receipt["revision"],
        )?;
        result["execution_brief"] = receipt["execution_brief"].take();
    }
    Ok(result)
}

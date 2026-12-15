use super::*;

#[derive(Args)]
pub(crate) struct AssignmentArgs {
    /// Native tix ID. A bound turn accepts only its own tix.
    pub(crate) id: Option<String>,
    /// Print a compact JSON view (default)
    #[arg(long, conflicts_with = "full")]
    brief: bool,
    /// Include selected assignment details in JSON
    #[arg(long)]
    full: bool,
}

pub(super) fn view(client: &Client<'_>, args: AssignmentArgs, context: bool) -> Output<Value> {
    let (origin, _) = canonical_origin(client.origin).map_err(input_error)?;
    validate_id(client.project).map_err(input_error)?;
    let principal = client
        .credentials
        .working_principal(client.project)
        .map_err(input_error)?;
    let binding = load_binding()?;
    if let Some(binding) = &binding {
        validate_execution_binding(binding, client.origin, client.project, &principal)?;
        if args.id.as_deref().is_some_and(|id| binding["ticket"] != id) {
            return Err(input_error(
                "the explicit tix ID differs from the turn binding",
            ));
        }
    }
    let id = match &binding {
        Some(binding) => Some(field(binding, "ticket")?),
        None => args.id.as_deref(),
    };
    let assignment = match id {
        Some(id) => read_assignment(client, id, &principal, binding.as_ref(), args.full)?,
        None if context => Value::Null,
        None => {
            return Err(input_error(
                "current requires a turn binding or an explicit tix ID",
            ));
        }
    };
    if context {
        Ok(json!({
            "environment":{"origin":origin,"project":client.project,"principal":principal},
            "assignment":assignment,
        }))
    } else {
        Ok(assignment)
    }
}

pub(super) fn load_binding() -> Output<Option<Value>> {
    env::var_os("TIXOLOGY_TURN_BINDING")
        .map(|path| {
            if path.is_empty() || path == "-" {
                return Err(input_error("invalid turn binding file"));
            }
            let bytes = Zeroizing::new(
                read_input(Path::new(&path))
                    .map_err(|_| input_error("cannot read turn binding"))?,
            );
            execution_brief::decode(&bytes).map_err(|_| input_error("invalid turn binding JSON"))
        })
        .transpose()
}

/// Read through the signed CLI transport and keep server error bodies out of diagnostics.
fn read(
    client: &Client<'_>,
    route: &str,
    decode: fn(&[u8]) -> serde_json::Result<Value>,
) -> Output<Option<Value>> {
    match client.query_with(Request::new(Method::GET, route, None), decode) {
        Ok(value) => Ok(Some(value)),
        Err((_, error)) => match error.downcast_ref::<retry::HttpFailure>() {
            Some(http) if http.status == StatusCode::NOT_FOUND => Ok(None),
            Some(http) => Err(failure(format!(
                "assignment read failed with HTTP {}",
                http.status
            ))),
            None => Err(failure("invalid or unavailable assignment evidence")),
        },
    }
}

fn required(client: &Client<'_>, route: &str) -> Output<Value> {
    read(client, route, execution_brief::decode_record)?
        .ok_or_else(|| failure("assignment evidence is missing or unreadable"))
}

fn read_assignment(
    client: &Client<'_>,
    id: &str,
    principal: &str,
    binding: Option<&Value>,
    full: bool,
) -> Output<Value> {
    validate_id(id).map_err(input_error)?;
    let route = format!("/tasks/{id}");
    let Some(brief) = read(
        client,
        &format!("{route}/execution-brief"),
        execution_brief::decode,
    )?
    else {
        if binding.is_some() {
            return Err(input_error("the bound assignment is stale or unreadable"));
        }
        return read_explicit(client, id, &route, full);
    };

    let payload = &brief["payload"];
    let generation = binding.map_or(&payload["generation"], |item| &item["generation"]);
    let revision = &payload["revision"];
    if generation.is_string() || binding.is_some() {
        execution_brief::check(&brief, client.project, id, generation, revision)?;
    } else {
        execution_brief::check_managed(&brief, client.project, id)?;
    }
    let task = &payload["task"];
    let path = task_path(task, id)?;
    if task["status"] != "claimed" {
        return Err(failure(
            "execution brief does not describe a claimed assignment",
        ));
    }

    if let Some(binding) = binding {
        let intake = required(client, &format!("{route}/intake"))?;
        if intake["project"] != client.project
            || intake["ticket"] != id
            || intake["claim_id"] != binding["claim"]
            || intake["revision"] != *revision
        {
            return Err(input_error("the bound claim or revision no longer matches"));
        }
    }
    let workflow = workflow_read(client, id, &route, path)?;
    if !workflow["work_revision"].is_null() && workflow["work_revision"] != *revision {
        return Err(failure(
            "workflow revision differs from the execution brief",
        ));
    }

    if generation.is_string() {
        let status = required(client, &format!("{route}/status"))?;
        if task_path(&status, id)? != path
            || status["status"] != "claimed"
            || status["claimant"] != principal
            || status["generation"] != *generation
            || status["expires_at"]
                .as_u64()
                .is_none_or(|expiry| expiry == 0)
        {
            return Err(input_error(
                "the bound or selected claim is no longer current",
            ));
        }
    } else if workflow["workflow"]["digest"] != payload["workflow"]["workflow_digest"]
        || workflow["workflow"]["state"] != payload["workflow"]["state"]
    {
        return Err(failure("workflow pin differs from the active role lease"));
    }

    let progress = &payload["progress"];
    let mut view = json!({
        "source":if binding.is_some() {"binding"} else {"explicit-lease"},
        "id":id, "path":path, "title":task["title"].as_str(), "status":"claimed",
        "revision":revision, "pending_revision":payload["input_revisions"]["pending"].as_u64(),
        "role":payload["workflow"]["role"].as_str(), "phase":phase(&workflow),
        "progress":{
            "confidence":progress["confidence"].as_str(),
            "next_action":progress["next_action"].as_str(),
            "completed":text_list(&progress["completed"])?,
            "remaining":text_list(&progress["remaining"])?,
        },
    });
    if full {
        view["details"] = details(task)?;
    }
    Ok(view)
}

fn read_explicit(client: &Client<'_>, id: &str, route: &str, full: bool) -> Output<Value> {
    let status = required(client, &format!("{route}/status"))?;
    let path = task_path(&status, id)?;
    let state = status["status"]
        .as_str()
        .ok_or_else(|| failure("missing assignment status"))?;
    let task = required(client, &format!("/nodes/{id}"))?;
    if task_path(&task, id)? != path {
        return Err(failure("task path differs from its status"));
    }
    let workflow = workflow_read(client, id, route, path)?;
    let mut view = json!({
        "source":"explicit", "id":id, "path":path, "title":task["title"].as_str(),
        "status":state, "revision":workflow["work_revision"].as_u64(),
        "record_version":task["version"].as_u64(), "pending_revision":null,
        "role":null, "phase":phase(&workflow), "progress":null,
    });
    if full {
        view["details"] = details(&task)?;
    }
    Ok(view)
}

fn task_path<'a>(row: &'a Value, id: &str) -> Output<&'a str> {
    row["path"]
        .as_str()
        .filter(|path| row["id"] == id && path.starts_with("/task/") && validate_path(path).is_ok())
        .ok_or_else(|| failure("task evidence has an unexpected ID or path"))
}

fn workflow_read(client: &Client<'_>, id: &str, route: &str, path: &str) -> Output<Value> {
    let result = required(client, &format!("{route}/workflow"))?;
    if result["id"] != id || result.get("workflow").is_none() {
        return Err(failure("workflow evidence has an unexpected ID or shape"));
    }
    let owner = &result["workflow"]["owning_phase"];
    if !owner.is_null()
        && (phase(&result).is_none()
            || owner["path"].as_str().is_none_or(|owner_path| {
                !owner_path.starts_with("/task/")
                    || validate_path(owner_path).is_err()
                    || !path.starts_with(owner_path)
            }))
    {
        return Err(failure("workflow evidence has an invalid owning phase"));
    }
    Ok(result)
}

fn phase(workflow: &Value) -> Option<&str> {
    workflow["workflow"]["owning_phase"]["id"]
        .as_str()
        .filter(|id| validate_id(id).is_ok())
}

fn text_list(value: &Value) -> Output<Option<Vec<&str>>> {
    if value.is_null() {
        return Ok(None);
    }
    value
        .as_array()
        .and_then(|items| items.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
        .map(Some)
        .ok_or_else(|| failure("invalid assignment text list"))
}

fn details(task: &Value) -> Output<Value> {
    let document = &task["document"];
    Ok(json!({
        "description":document["description"].as_str(),
        "criteria":text_list(&document["criteria"])?,
        "first_action":document["first_action"].as_str(),
    }))
}

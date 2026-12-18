//! Signed staged RDF upload using a reproducible manifest and immutable parts.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Write},
};

use serde::Deserialize;

use crate::{
    CliError, Credentials, MAX_BODY, Method, Request, Result, Value, failure, input_error, json,
    rdf_preflight::PreparedTurtle, response, unknown_outcome,
};

const ROUTE: &str = "/imports/rdf-stage";
const PROTOCOL: &str = "rdf-stage-v1";
const VALIDATION_PROTOCOL: &str = "generation-v1";
// Bound one invocation, including a schema recheck, while leaving room for
// validation of an expanded publication and its current revision.
const VALIDATION_WINDOW: usize = 512;
const MAX_VALIDATION_ADVANCES: usize = 4 * VALIDATION_WINDOW;

mod capacity;

pub(crate) struct StagedImport {
    expected_version: Option<i64>,
    metadata: Value,
    turtle: PreparedTurtle<File>,
}

struct Client<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

impl Client<'_> {
    fn query(&self, request: Request) -> std::result::Result<Value, CliError> {
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let mut reply = response(request, url, self.credentials)?;
        let body = reply.body_mut().read_to_vec().map_err(unknown_outcome)?;
        serde_json::from_slice(&body).map_err(unknown_outcome)
    }

    fn capability(&self) -> std::result::Result<Value, CliError> {
        let missing = || {
            input_error(format!(
                "this Turtle import needs {PROTOCOL}; upgrade the service, then retry with the same source"
            ))
        };
        let capability = self
            .query(Request::new(Method::GET, ROUTE, None))
            .map_err(|error| {
                let detail = error.1.to_string();
                if detail.starts_with("HTTP 404 ") || detail.starts_with("HTTP 405 ") {
                    missing()
                } else {
                    error
                }
            })?;
        if capability["protocol"] != PROTOCOL {
            return Err(missing());
        }
        Ok(capability)
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum State {
    Staged,
    Committed,
}

#[derive(Deserialize)]
struct Status {
    id: String,
    state: State,
    version: u64,
    missing: BTreeSet<usize>,
    active: Option<bool>,
    active_version: Option<u64>,
}

impl Status {
    fn verify(
        value: &Value,
        expected_id: Option<&str>,
        part_count: usize,
    ) -> std::result::Result<Self, CliError> {
        let status: Self = serde_json::from_value(value.clone()).map_err(unknown_outcome)?;
        if status.id.len() != 64
            || !status
                .id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || expected_id.is_some_and(|expected| status.id != expected)
            || status
                .missing
                .last()
                .is_some_and(|index| *index >= part_count)
            || (status.state == State::Committed && !status.missing.is_empty())
        {
            return Err(unknown_outcome("invalid staged RDF receipt"));
        }
        if status.state == State::Committed
            && (status.active == Some(false)
                || status
                    .active_version
                    .is_some_and(|version| version != status.version))
        {
            return Err(failure(format!(
                "committed RDF receipt for version {} was superseded; use a new --operation ID only if you intend to publish again",
                status.version
            )));
        }
        Ok(status)
    }
}

fn resume_hint((code, error): CliError) -> CliError {
    if code == 3 {
        return (code, format!(
            "{error}. Retry with the same destination, source, options and input bytes to resume; replay standard input when using '-'."
        ).into());
    }
    (code, error)
}

impl StagedImport {
    pub(crate) fn new(
        mut metadata: Value,
        turtle: PreparedTurtle<File>,
        expected_version: Option<i64>,
    ) -> Result<Self> {
        if !metadata["destination"]
            .as_str()
            .is_some_and(|path| path.starts_with("/spec/") || path.starts_with("/history/"))
        {
            return Err(
                "multipart Turtle import requires a destination in /spec/ or /history/".into(),
            );
        }
        // Bound the exact begin envelope without a remote version lookup.
        metadata["expected_version"] = expected_version.unwrap_or(i64::MAX).into();
        metadata["manifest"] = hex::encode(turtle.manifest.encode()).into();
        if serde_json::to_vec(&metadata)?.len() > MAX_BODY {
            return Err("multipart Turtle manifest exceeds the 64 KiB request limit".into());
        }
        Ok(Self {
            expected_version,
            metadata,
            turtle,
        })
    }

    pub(crate) fn publish(
        mut self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
        check: bool,
    ) -> std::result::Result<(), CliError> {
        let client = Client {
            origin,
            project,
            credentials,
        };
        self.turtle.verify_spool().map_err(failure)?;
        let capability = client.capability()?;
        if check {
            let report = self.check_capacity(&capability, |request| client.query(request))?;
            return writeln!(io::stdout().lock(), "{report}").map_err(failure);
        }
        let validate = match capability["publication"].get("validation") {
            None => false,
            Some(profile) if profile == VALIDATION_PROTOCOL => true,
            Some(_) => return Err(input_error("unsupported staged RDF validation protocol")),
        };
        for (key, required) in capacity::usage(&self.turtle) {
            let ceiling = capacity::limit(&capability, key)?;
            if required > ceiling {
                return Err(input_error(format!(
                    "multipart Turtle input exceeds the service {key} limit ({required} > {ceiling})"
                )));
            }
        }
        if self.expected_version.is_none() {
            let version = client.query(Request::post(
                format!("{ROUTE}/version"),
                json!({
                    "destination": self.metadata["destination"], "source": self.metadata["source"],
                }),
            ))?["version"]
                .as_i64()
                .filter(|version| *version >= 0)
                .ok_or_else(|| failure("invalid staged RDF binding version"))?;
            self.metadata["expected_version"] = version.into();
        }
        let body = serde_json::to_vec(&self.metadata).map_err(input_error)?;
        let result = self.upload(&client, body, validate).map_err(resume_hint)?;
        let mut output = io::stdout().lock();
        writeln!(output, "{}", result.get("result").unwrap_or(&result)).map_err(unknown_outcome)
    }

    fn upload(
        &mut self,
        client: &Client<'_>,
        body: Vec<u8>,
        validate: bool,
    ) -> std::result::Result<Value, CliError> {
        let count = self.turtle.manifest.parts().len();
        let begin = client.query(Request::new(Method::POST, ROUTE, Some(body)))?;
        let mut status = Status::verify(&begin, None, count)?;
        if status.state == State::Committed {
            return Ok(begin);
        }
        let id = std::mem::take(&mut status.id);
        let version = status.version;
        while let Some(index) = status.missing.first().copied() {
            let previous = std::mem::take(&mut status.missing);
            let part = self
                .turtle
                .part(index)
                .map_err(failure)?
                .ok_or_else(|| failure("part is absent from the verified Turtle spool"))?;
            let mut request = Request::new(
                Method::POST,
                format!("{ROUTE}/{id}/parts/{index}"),
                Some(part),
            );
            request.content_type = "application/n-triples";
            let reply = client.query(request)?;
            status = Status::verify(&reply, Some(&id), count)?;
            if status.state == State::Committed {
                return Ok(reply);
            }
            if status.version != version
                || status.missing.contains(&index)
                || !status.missing.is_subset(&previous)
            {
                return Err(unknown_outcome("staged RDF part was not acknowledged"));
            }
        }
        publish_stage(
            &id,
            version,
            count,
            &self.metadata["source"],
            validate,
            |request| client.query(request),
        )
    }
}

fn publish_stage(
    id: &str,
    version: u64,
    count: usize,
    source: &Value,
    validate: bool,
    mut query: impl FnMut(Request) -> std::result::Result<Value, CliError>,
) -> std::result::Result<Value, CliError> {
    let mut remaining = 0..MAX_VALIDATION_ADVANCES;
    let mut rechecked = false;
    loop {
        if validate
            && let Some(receipt) =
                advance_validation(&mut query, id, version, count, &mut remaining)?
        {
            return Ok(receipt);
        }
        let reply = match query(Request::new(
            Method::POST,
            format!("{ROUTE}/{id}/commit"),
            None,
        )) {
            Err((1, error))
                if validate
                    && !rechecked
                    && error
                        .downcast_ref::<crate::retry::SchemaRecheck>()
                        .and_then(|signal| signal.upload_source.as_deref())
                        .is_some_and(|name| source == name) =>
            {
                rechecked = true;
                continue;
            }
            result => result?,
        };
        if Status::verify(&reply, Some(id), count)?.state != State::Committed {
            return Err(unknown_outcome(
                "staged RDF publication was not acknowledged",
            ));
        }
        return Ok(reply);
    }
}

fn advance_validation(
    query: &mut impl FnMut(Request) -> std::result::Result<Value, CliError>,
    id: &str,
    version: u64,
    part_count: usize,
    remaining: &mut std::ops::Range<usize>,
) -> std::result::Result<Option<Value>, CliError> {
    let route = format!("{ROUTE}/{id}/advance");
    for step in remaining {
        let reply = query(Request::new(Method::POST, &route, None))?;
        let status = Status::verify(&reply, Some(id), part_count)?;
        if status.state == State::Committed {
            return Ok(Some(reply));
        }
        if status.version != version || !status.missing.is_empty() {
            return Err(unknown_outcome("invalid staged RDF validation progress"));
        }
        match reply["validated"].as_bool() {
            Some(true) => return Ok(None),
            Some(false) => {
                let done = step + 1;
                if done.is_multiple_of(64) && done < MAX_VALIDATION_ADVANCES {
                    let action = if done.is_multiple_of(VALIDATION_WINDOW) {
                        "continuing same stage"
                    } else {
                        "in progress"
                    };
                    let _ = writeln!(
                        io::stderr().lock(),
                        "RDF validation {action}, stage {id} version {version}, {done}/{MAX_VALIDATION_ADVANCES} advances"
                    );
                }
            }
            None => return Err(unknown_outcome("invalid staged RDF validation progress")),
        }
    }
    Err(unknown_outcome(format!(
        "staged RDF validation advance limit reached ({MAX_VALIDATION_ADVANCES}), stage {id} version {version}"
    )))
}

#[test]
fn expanded_publication_can_finish_after_1024_advances() {
    let id = "a".repeat(64);
    let mut advances = 0;
    let reply = publish_stage(&id, 4, 1, &json!("name"), true, |request| {
        if request.route.ends_with("/commit") {
            assert_eq!(advances, 1100);
            return Ok(json!({"id":id,"state":"committed","version":5,"missing":[]}));
        }
        advances += 1;
        Ok(json!({"id":id,"state":"staged","version":4,"missing":[],"validated":advances==1100}))
    })
    .unwrap();
    assert_eq!(reply["version"], 5);
}

#[test]
fn schema_recheck_shares_the_advance_budget_across_commit_attempts() {
    let id = "a".repeat(64);
    let mut steps = 0;
    let mut commits = 0;
    let error = publish_stage(&id, 4, 1, &json!("name"), true, |request| {
        if request.route.ends_with("/commit") {
            commits += 1;
            assert_eq!(steps, MAX_VALIDATION_ADVANCES - 1);
            return Err(failure(crate::retry::SchemaRecheck {
                upload_source: Some("name".into()),
                diagnostic: String::new(),
            }));
        }
        assert_eq!(request.route, format!("{ROUTE}/{id}/advance"));
        steps += 1;
        assert!(steps <= MAX_VALIDATION_ADVANCES);
        Ok(json!({"id":id,"state":"staged","version":4,"missing":[],"validated":steps == MAX_VALIDATION_ADVANCES - 1}))
    })
    .unwrap_err();
    assert_eq!((commits, steps, error.0), (1, MAX_VALIDATION_ADVANCES, 3));
    assert!(error.1.to_string().contains("advance limit"));
}

#[cfg(test)]
mod capacity_tests;

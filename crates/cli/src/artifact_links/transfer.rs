use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::http::{Method, Response};

use crate::{CliError, Credentials, Request, failure, http_agent, input_error};

const CHUNK: usize = 1024 * 1024;
const MAX_FILE_BYTES: u64 = 256 * CHUNK as u64;
const JSON_LIMIT: u64 = 2 * CHUNK as u64;

#[derive(clap::Args)]
pub(crate) struct Upload {
    id: String,
    file: PathBuf,
    #[arg(long)]
    media_type: String,
    #[arg(long)]
    provenance: String,
    #[arg(long)]
    retention_policy: String,
}

pub(super) fn upload_route(id: &str) -> crate::Result<String> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9'|b'a'..=b'f'))
    {
        return Err("expected a 32-character lowercase hexadecimal upload ID".into());
    }
    Ok(format!("/artifact-uploads/{id}"))
}

struct Transfer<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
    agent: ureq::Agent,
}

impl<'a> Transfer<'a> {
    fn new(
        origin: &'a str,
        project: &'a str,
        credentials: &'a Credentials,
    ) -> Result<Self, CliError> {
        let url = Request::new(Method::GET, "/", None)
            .url(origin, project)
            .map_err(input_error)?;
        Ok(Self {
            origin,
            project,
            credentials,
            agent: http_agent(&url, Duration::from_secs(30)),
        })
    }

    fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
        binary: bool,
    ) -> Result<Response<ureq::Body>, CliError> {
        let request = Request::new(method, path, None);
        let url = request
            .url(self.origin, self.project)
            .map_err(input_error)?;
        let mut dispatched = false;
        for attempt in 0..3 {
            let proof = match self.credentials.sign_nostr(
                &url,
                request.method.as_str(),
                body.unwrap_or_default(),
            ) {
                Ok(proof) => proof,
                Err((_, error)) if attempt < 2 && error.is::<crate::session::Unavailable>() => {
                    thread::sleep(Duration::from_millis(150));
                    continue;
                }
                Err((code, error)) => {
                    let detail = format!("could not sign {} {}: {error}", request.method, path);
                    return Err(if dispatched && request.method != Method::GET {
                        crate::unknown_outcome(detail)
                    } else {
                        (code, detail.into())
                    });
                }
            };
            let mut builder = ureq::http::Request::builder()
                .method(request.method.clone())
                .uri(url.as_str())
                .header("authorization", proof.as_str());
            if body.is_some() {
                builder = builder.header(
                    "content-type",
                    if binary {
                        "application/octet-stream"
                    } else {
                        "application/json"
                    },
                );
            }
            dispatched = true;
            let result = self
                .agent
                .run(builder.body(body.unwrap_or_default()).map_err(failure)?);
            match result {
                Ok(response) if response.status().is_success() => return Ok(response),
                Ok(response) if !matches!(response.status().as_u16(), 502 | 503 | 504) => {
                    return Err(failure(format!(
                        "artifact request returned HTTP {}",
                        response.status()
                    )));
                }
                Ok(response) if attempt == 2 => {
                    return Err(if request.method == Method::GET {
                        failure(format!(
                            "artifact request returned HTTP {}",
                            response.status()
                        ))
                    } else {
                        crate::unknown_outcome(format!(
                            "artifact request returned HTTP {}",
                            response.status()
                        ))
                    });
                }
                Err(error) if attempt == 2 => {
                    return Err(if request.method == Method::GET {
                        failure(error)
                    } else {
                        crate::unknown_outcome(error)
                    });
                }
                _ => thread::sleep(Duration::from_millis(150)),
            }
        }
        unreachable!("retry loop returns on its final attempt")
    }

    fn json(&self, method: Method, path: &str, body: Option<&[u8]>) -> Result<Value, CliError> {
        let read_only = method == Method::GET;
        let mut reply = self.call(method, path, body, false)?;
        let invalid = |error: &str| {
            if read_only {
                failure(error.to_owned())
            } else {
                crate::unknown_outcome(error)
            }
        };
        let mut bytes = Vec::new();
        reply
            .body_mut()
            .as_reader()
            .take(JSON_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| invalid(&format!("artifact response was interrupted: {error}")))?;
        if bytes.len() as u64 > JSON_LIMIT {
            return Err(invalid("artifact response exceeds the response limit"));
        }
        serde_json::from_slice(&bytes).map_err(|_| invalid("invalid artifact response JSON"))
    }
}

fn matches_checkpoint(progress: &Value, id: &str, expected: &Value) -> bool {
    progress["id"] == id
        && progress["chunk_size"] == CHUNK
        && [
            "size",
            "sha256",
            "media_type",
            "provenance",
            "retention_policy",
        ]
        .iter()
        .all(|field| progress.get(field) == expected.get(field) && expected.get(field).is_some())
}

pub(crate) fn upload(
    args: &Upload,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Result<(), CliError> {
    let route = upload_route(&args.id).map_err(input_error)?;
    let mut source = File::open(&args.file).map_err(input_error)?;
    let metadata = source.metadata().map_err(input_error)?;
    if !metadata.is_file() {
        return Err(input_error("upload requires a regular file"));
    }
    if metadata.len() > MAX_FILE_BYTES {
        return Err(input_error("artifact exceeds the 256 MiB file limit"));
    }
    let mut digest = Sha256::new();
    let size =
        io::copy(&mut (&mut source).take(MAX_FILE_BYTES + 1), &mut digest).map_err(input_error)?;
    if size > MAX_FILE_BYTES {
        return Err(input_error("artifact exceeds the 256 MiB file limit"));
    }
    let hash = hex::encode(digest.finalize());
    let expected = json!({"size":size,"sha256":hash,"media_type":args.media_type,
        "provenance":args.provenance,"retention_policy":args.retention_policy});
    let client = Transfer::new(origin, project, credentials)?;
    let init = serde_json::to_vec(&expected).map_err(failure)?;
    client.json(Method::POST, &route, Some(&init))?;
    let progress = client.json(Method::GET, &route, None)?;
    let chunks = size.div_ceil(CHUNK as u64);
    let next = progress["next_position"]
        .as_u64()
        .filter(|position| *position <= chunks)
        .ok_or_else(|| failure("invalid artifact upload checkpoint"))?;
    if !matches_checkpoint(&progress, &args.id, &expected) {
        return Err(failure(
            "artifact upload checkpoint does not match the local file",
        ));
    }
    source
        .seek(io::SeekFrom::Start((next * CHUNK as u64).min(size)))
        .map_err(input_error)?;
    let mut buffer = vec![0; CHUNK];
    for position in next..chunks {
        let length = (size - position * CHUNK as u64).min(CHUNK as u64) as usize;
        source
            .read_exact(&mut buffer[..length])
            .map_err(input_error)?;
        client.call(
            Method::PUT,
            &format!("{route}/chunks/{position}"),
            Some(&buffer[..length]),
            true,
        )?;
    }
    if source.read(&mut [0]).map_err(input_error)? != 0 {
        return Err(input_error("upload file changed while reading"));
    }
    let result = client.json(Method::POST, &format!("{route}/finalize"), Some(b"{}"))?;
    if result["id"] != args.id || result["sha256"] != hash || result["size"] != size {
        return Err(failure("finalized artifact does not match the local file"));
    }
    writeln!(io::stdout().lock(), "{result}").map_err(failure)
}

fn write_chunk(
    client: &Transfer<'_>,
    path: &str,
    size: u64,
    file: &mut File,
    digest: &mut Sha256,
) -> Result<(), CliError> {
    let mut response = client.call(Method::GET, path, None, false)?;
    if response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some("application/octet-stream")
    {
        return Err(failure("invalid artifact chunk transport"));
    }
    let mut body = response.body_mut().as_reader().take(size + 1);
    let mut bytes = Vec::new();
    body.read_to_end(&mut bytes).map_err(failure)?;
    if bytes.len() as u64 != size {
        return Err(failure("artifact chunk length mismatch"));
    }
    digest.update(&bytes);
    file.write_all(&bytes).map_err(failure)
}

pub(crate) fn download(
    id: &str,
    output: &Path,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Result<(), CliError> {
    upload_route(id).map_err(input_error)?;
    let path = format!("/artifacts/{id}");
    let client = Transfer::new(origin, project, credentials)?;
    let meta = client.json(Method::GET, &path, None)?;
    let mode = meta["download"]["mode"]
        .as_str()
        .filter(|mode| matches!(*mode, "bytes" | "chunks"))
        .ok_or_else(|| failure("artifact has no downloadable archive bytes"))?;
    let size = meta["size"]
        .as_u64()
        .ok_or_else(|| failure("missing artifact length"))?;
    if size > MAX_FILE_BYTES {
        return Err(failure("artifact exceeds the 256 MiB file limit"));
    }
    let expected = meta["sha256"]
        .as_str()
        .ok_or_else(|| failure("missing artifact digest"))?;
    if meta["id"] != id
        || expected.len() != 64
        || !expected
            .bytes()
            .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
    {
        return Err(failure("invalid artifact metadata"));
    }
    let folder = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(folder).map_err(input_error)?;
    let mut digest = Sha256::new();
    if mode == "chunks" {
        for position in 0..size.div_ceil(CHUNK as u64) {
            let length = (size - position * CHUNK as u64).min(CHUNK as u64);
            write_chunk(
                &client,
                &format!("{path}/chunks/{position}"),
                length,
                temp.as_file_mut(),
                &mut digest,
            )?;
        }
    } else {
        if size > CHUNK as u64 {
            return Err(failure("single-object archive exceeds the transfer limit"));
        }
        let value = client.json(Method::GET, &format!("{path}/bytes"), None)?;
        let bytes = STANDARD
            .decode(
                value["data"]
                    .as_str()
                    .ok_or_else(|| failure("missing archive bytes"))?,
            )
            .map_err(failure)?;
        if bytes.len() as u64 != size {
            return Err(failure("artifact length mismatch"));
        }
        digest.update(&bytes);
        temp.write_all(&bytes).map_err(failure)?;
    }
    if hex::encode(digest.finalize()) != expected {
        return Err(failure("artifact digest mismatch"));
    }
    temp.as_file().sync_all().map_err(failure)?;
    temp.persist_noclobber(output).map_err(failure)?;
    writeln!(
        io::stdout().lock(),
        "{}",
        json!({"id":id,"size":size,"sha256":expected,"output":output})
    )
    .map_err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_requires_every_original_manifest_field() {
        let expected = json!({"size":12,"sha256":"digest","media_type":"text/plain",
            "provenance":"fixture","retention_policy":"test"});
        let mut progress = expected.clone();
        progress["id"] = json!("upload");
        progress["chunk_size"] = json!(CHUNK);
        assert!(matches_checkpoint(&progress, "upload", &expected));
        progress.as_object_mut().unwrap().remove("sha256");
        assert!(!matches_checkpoint(&progress, "upload", &expected));
        progress["sha256"] = json!("changed");
        assert!(!matches_checkpoint(&progress, "upload", &expected));
    }
}

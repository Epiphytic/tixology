use super::*;

const API: &str = "/v1/passkeys/listener-pairings";

fn field<'a>(value: &'a Value, key: &str) -> crate::Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| why("invalid listener pairing response"))
}

pub(super) fn pair(
    root: PathBuf,
    config: Config,
    origin: &str,
    allow_write: bool,
    allow_admin: bool,
    print_url: bool,
) -> crate::Result<()> {
    let (origin, url) = crate::canonical_origin(origin)?;
    if url.scheme() != "https" && url.host_str() != Some("localhost") {
        return Err(why("listener pairing requires HTTPS"));
    }
    let guard = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("listener.lock"))?;
    if unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(why("listener already owns this root"));
    }
    let local = Local {
        root,
        config,
        draining: AtomicBool::new(false),
        clients: AtomicUsize::new(0),
    };
    let secret = Zeroizing::new(random()?);
    let pairing = tixology_identity::public_key(&secret)?;
    let code = Zeroizing::new(random()?[..32].to_owned());
    let compare = hex::encode(sha2::Sha256::digest(code.as_bytes()));
    let post = |verb: &str, mut body: Value| {
        body["pairing"] = json!(pairing);
        signed_post(&origin, &secret, &format!("{API}/{verb}"), &body)
    };
    post("register", json!({"compare_digest":compare}))?;
    let link = format!(
        "{origin}/v1/deployment/request#listener={pairing}&code={}",
        code.as_str()
    );
    println!("{link}");
    std::io::stdout().flush()?;
    if !print_url {
        #[cfg(target_os = "macos")]
        let opener = "open";
        #[cfg(target_os = "linux")]
        let opener = "xdg-open";
        let _ = Command::new(opener).arg(&link).status();
    }
    let until = now()? + 600;
    let mut worker = None;
    while now()? < until {
        let poll = post("poll", json!({}))?;
        match poll["state"].as_str() {
            Some("stopped") => break,
            Some("pending") if worker.is_none() => {
                let intent = &poll["intent"];
                let allowed = match intent["mode"].as_str() {
                    Some("read-only") => true,
                    Some("read-write") => allow_write,
                    Some("admin") => allow_admin,
                    _ => false,
                };
                if !allowed {
                    post("reject", json!({}))?;
                    break;
                }
                let secret = Zeroizing::new(random()?);
                let key = tixology_identity::public_key(&secret)?;
                let expires = poll["expires_at"]
                    .as_i64()
                    .ok_or_else(|| why("invalid pairing expiry"))?;
                let manifest = json!({
                    "origin":origin,"human":poll["human"],"device":poll["device"],"worker":key,
                    "agent":intent["agent"],"mode":intent["mode"],"projects":intent["projects"],
                    "nonce":random()?, "expires_at":expires,
                });
                let location = private_dir(&local.root.join("keys").join(&key), true)?;
                write_private(&location.join("key"), secret.as_bytes())?;
                write_private(
                    &location.join("manifest.json"),
                    &serde_json::to_vec(&manifest)?,
                )?;
                post("offer", json!({"manifest":manifest}))?;
                worker = Some(key);
            }
            Some("review") if poll["canonical_manifest"].is_string() => {
                let key = worker
                    .as_deref()
                    .ok_or_else(|| why("listener has no prepared worker"))?;
                let (expected, secret) = prepared(&local.root, key)?;
                let raw = field(&poll, "canonical_manifest")?;
                if serde_json::from_str::<Value>(raw)? != expected {
                    return Err(why("review changed the prepared manifest"));
                }
                let url = format!("{origin}/v1/passkeys/agent-sessions/proof");
                let worker_proof = tixology_identity::sign(
                    &secret,
                    &url,
                    "POST",
                    raw.as_bytes(),
                    now()?,
                    &random()?,
                )?;
                post("proof", json!({"worker_proof":worker_proof}))?;
            }
            Some("ready") if poll["session"].is_string() => {
                let key = worker
                    .as_deref()
                    .ok_or_else(|| why("listener has no prepared worker"))?;
                let next = post("pickup", json!({}))?;
                if let Some(job) = next["job"].as_object() {
                    let job = Value::Object(job.clone());
                    let request = field(&job, "request")?;
                    let message = ConversationMessage {
                        conversation: field(&job, "conversation")?.into(),
                        message: field(&job, "message")?.into(),
                    };
                    let result = run(
                        &local,
                        key,
                        field(&job, "session")?,
                        field(&job, "project")?,
                        request,
                        RunInput::Conversation(&message),
                    );
                    let state = if result.is_ok_and(|receipt| receipt["outcome"] == "succeeded") {
                        "done"
                    } else {
                        "held"
                    };
                    post("complete", json!({"request":request,"state":state}))?;
                }
            }
            _ => {}
        }
        thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

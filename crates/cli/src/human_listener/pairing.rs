use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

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
    reap_expired(&local.root)?;
    let secret = Zeroizing::new(random()?);
    let pairing = tixology_identity::public_key(&secret)?;
    let code = Zeroizing::new(random()?[..32].to_owned());
    let compare = hex::encode(sha2::Sha256::digest(code.as_bytes()));
    let post = |verb: &str, mut body: Value| {
        body["pairing"] = json!(pairing);
        let url = format!("{API}/{verb}");
        let mut result = signed_post(origin, &secret, &url, &body);
        for _ in 0..2 {
            if result.is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(250));
            result = signed_post(origin, &secret, &url, &body);
        }
        result
    };
    let issued_at = now()?;
    let until = issued_at + 600;
    let claim_expiry = issued_at + 60;
    let simulator_project = placement::Profile::offered_project(&local.root, origin);
    let offer = json!({"pairing":pairing,"compare_digest":compare,"expires_at":until,"claim_expires_at":claim_expiry,"simulator_project":simulator_project});
    let offer_proof = tixology_identity::sign(
        &secret,
        &format!("{origin}{API}/ticket"),
        "POST",
        &serde_json::to_vec(&offer)?,
        issued_at,
        &random()?,
    )?;
    let ticket = URL_SAFE_NO_PAD.encode(serde_json::to_vec(
        &json!({"offer":offer,"proof":offer_proof}),
    )?);
    let link = format!("{origin}/v1/deployment/request#listener={pairing}&ticket={ticket}");
    eprintln!("Listener comparison code: {}", code.as_str());
    if print_url {
        println!("{link}");
        std::io::stdout().flush()?;
    } else {
        #[cfg(target_os = "macos")]
        let opener = "open";
        #[cfg(target_os = "linux")]
        let opener = "xdg-open";
        if !Command::new(opener)
            .arg(&link)
            .status()
            .is_ok_and(|status| status.success())
        {
            eprintln!("Open {link} and compare the listener code.");
        }
    }
    let mut worker = None;
    let run_pairing = (|| -> crate::Result<()> {
        let mut following = false;
        let mut warm_pin = None;
        let mut cleanup_at = Instant::now() + Duration::from_secs(5);
        while now()? < until {
            if Instant::now() >= cleanup_at {
                let _ = reap_expired(&local.root);
                let _ = placement::Run::sweep(&local.root);
                cleanup_at = Instant::now() + Duration::from_secs(5);
            }
            let (cold_ready, warm) = if simulator_project.is_some() {
                placement::Profile::availability(&local.root, origin)
            } else {
                (false, None)
            };
            if warm_pin.is_none() {
                warm_pin = warm.clone();
            }
            let warm_ready = warm.is_some() && warm == warm_pin;
            let poll = post(
                "poll",
                json!({"simulator_ready":{"cold":cold_ready,"warm":warm_ready,"observed_at":now()?}}),
            )?;
            let state = poll["state"].as_str();
            if state == Some("waiting") && (following || now()? >= claim_expiry) {
                break;
            }
            if !following
                && state != Some("waiting")
                && !print_url
                && let (Some(human), Some(device)) =
                    (poll["human"].as_str(), poll["device"].as_str())
            {
                eprintln!("Claimed by {human} on device {device}");
            }
            following |= state != Some("waiting");
            match state {
                Some("stopped" | "expired") => break,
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
                    write_private(
                        &location.join("manifest.json"),
                        &serde_json::to_vec(&manifest)?,
                    )?;
                    write_private(&location.join("key"), secret.as_bytes())?;
                    worker = Some(key);
                    post("offer", json!({"manifest":manifest}))?;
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
                    let review = field(&poll, "review")?;
                    let url = format!("{origin}/v1/passkeys/agent-sessions/proof/{review}");
                    let worker_proof = tixology_identity::sign(
                        &secret,
                        &url,
                        "POST",
                        raw.as_bytes(),
                        now()?,
                        &random()?,
                    )?;
                    if let Err(error) = post(
                        "proof",
                        json!({"review":review,"worker_proof":worker_proof}),
                    ) {
                        let fresh = post("poll", json!({}))?;
                        if fresh["review_required"] != true
                            && fresh["review"] == review
                            && fresh["state"] != "ready"
                        {
                            return Err(error);
                        }
                    }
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
                        let selected: placement::Placement =
                            serde_json::from_value(poll["placement"].clone())?;
                        let simulated = match selected {
                            placement::Placement::Local => None,
                            placement::Placement::Simulated { mode } => Some(mode),
                        };
                        if let Some(mode) = simulated {
                            let (cold, warm) =
                                placement::Profile::availability(&local.root, origin);
                            let ready = match mode {
                                placement::Mode::Cold => cold,
                                placement::Mode::Warm => warm.is_some() && warm == warm_pin,
                            };
                            if !ready {
                                post("complete", json!({"request":request,"state":"declined"}))?;
                                continue;
                            }
                        }
                        let result = run(
                            &local,
                            key,
                            field(&job, "session")?,
                            field(&job, "project")?,
                            request,
                            RunInput::Conversation(&message),
                            simulated,
                            if matches!(simulated, Some(placement::Mode::Warm)) {
                                warm_pin.as_deref()
                            } else {
                                None
                            },
                        );
                        let state = if result.is_ok_and(|receipt| receipt["outcome"] == "succeeded")
                        {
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
    })();
    let remote_stopped = post("reject", json!({})).is_ok_and(|reply| reply["state"] == "stopped");
    if (remote_stopped || now()? >= until)
        && let Some(worker) = worker
    {
        let (_, secret) = prepared(&local.root, &worker)?;
        let runs = local.root.join("runs").join(&worker);
        if !runs.exists() || retire_requests(&local.root, &runs, origin, &secret, true)? {
            if runs.exists() {
                fs::remove_dir_all(runs)?;
            }
            fs::remove_dir_all(key_dir(&local.root, &worker)?)?;
        }
    }
    run_pairing
}

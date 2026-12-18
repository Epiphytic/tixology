use super::*;
use std::collections::BTreeSet;

pub(in crate::secrets_runtime) fn controller(
    target: &Target<'_>,
    fd: RawFd,
    recipes: &Path,
    policy_sha256: &str,
) -> Output<()> {
    target.native_secret()?;
    if !hex_digest(policy_sha256) {
        return Err(input_error("expected the trusted consumer policy SHA-256"));
    }
    let recipients = manager::managed_recipients(recipes)?;
    let stream = take_stream(fd)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| failure("could not configure the private secret controller connection"))?;
    serve_stream(&stream, |binding, prefetch| {
        let permitted = permit(target, binding, &recipients, policy_sha256);
        let cutoff = Some(Instant::now() + Duration::from_secs(2));
        permitted
            && prefetch
                .is_none_or(|prefetch| supervision::managed_provider_ready(binding, prefetch))
            && crate::recovery_budget::with_attempt(cutoff, |_| {
                update(target, binding, prefetch.is_some()).is_ok()
            })
    })
}

fn permit(
    target: &Target<'_>,
    binding: &SecretBinding,
    recipients: &BTreeMap<String, BTreeSet<String>>,
    policy_sha256: &str,
) -> bool {
    valid_recipient(binding)
        && binding.manager == target.key
        && binding.deployment == target.deployment
        && binding.request_id == binding.recipient_key()
        && binding
            .recipient
            .as_ref()
            .is_some_and(|recipient| recipient.policy_digest == policy_sha256)
        && recipients
            .get(&binding.reference)
            .is_some_and(|keys| keys.contains(&binding.worker))
}

fn serve_stream(
    stream: &UnixStream,
    mut apply: impl FnMut(&SecretBinding, Option<bool>) -> bool,
) -> Output<()> {
    let mut reader = io::BufReader::new(stream);
    let mut connected = true;
    while let Some(command) = read_record::<Control>(&mut reader)? {
        match command {
            Control::Authorize { binding, prefetch } if connected => {
                let approved = apply(&binding, Some(prefetch));
                let reply = ControlReply {
                    request: binding.request_id,
                    approved,
                };
                connected = channel::report(stream, &reply).is_ok();
            }
            Control::Retire { binding } => {
                // Retire is a best-effort one-way notification. Process every buffered
                // retirement even when a failed startup has already closed its endpoint.
                apply(&binding, None);
            }
            Control::Authorize { .. } => {}
        }
    }
    Ok(())
}

fn update(target: &Target<'_>, binding: &SecretBinding, authorize: bool) -> Output<()> {
    if authorize {
        let current: Receipt =
            target.post("/secrets/recipient-status", json!({"binding":binding}))?;
        let authorized: Receipt = target.post(
            "/secrets/authorize-recipient",
            json!({"binding":binding,"previous":current.recipient}),
        )?;
        if authorized.active_for(binding) {
            return Ok(());
        }
    } else {
        let retired: Receipt =
            target.post("/secrets/revoke-recipient", json!({"binding":binding}))?;
        if retired.state == "revoked"
            && retired.recipient.as_deref() == Some(binding.recipient_key())
        {
            return Ok(());
        }
    }
    Err(failure(
        "secret controller could not verify the manager receipt",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> SecretBinding {
        SecretBinding {
            deployment: deployment("http://127.0.0.1:1", "fixture").unwrap(),
            ticket: "task".into(),
            worker: tixology_identity::public_key(&"02".repeat(32)).unwrap(),
            lease_generation: "a".repeat(64),
            reference: "one".into(),
            manager: tixology_identity::public_key(&"01".repeat(32)).unwrap(),
            checkout_generation: "b".repeat(64),
            request_id: tixology_identity::public_key(&"03".repeat(32)).unwrap(),
            expires_at: now().unwrap() + 60,
            recipient: Some(SecretRecipient {
                key: tixology_identity::public_key(&"03".repeat(32)).unwrap(),
                revision: 1,
                policy_digest: "c".repeat(64),
            }),
        }
    }

    #[test]
    fn disconnected_startup_processes_every_buffered_retirement() {
        let (worker, controller) = UnixStream::pair().unwrap();
        let first = fixture();
        let mut second = first.clone();
        second.reference = "two".into();
        write_record(
            &worker,
            &Control::Authorize {
                binding: first.clone(),
                prefetch: true,
            },
        )
        .unwrap();
        let credentials = Credentials::Nostr(Zeroizing::new("02".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "fixture", &credentials).unwrap();
        let entries = [first, second]
            .into_iter()
            .map(|binding| {
                let consumer = serde_json::from_value(json!({
                    "argv":["/usr/bin/true"],"sha256":"d".repeat(64),"timeout_seconds":1,
                }))
                .unwrap();
                (
                    binding.reference.clone(),
                    Entry {
                        binding,
                        private_key: Zeroizing::new("03".repeat(32)),
                        consumer,
                    },
                )
            })
            .collect();
        drop(Claim {
            target: &target,
            entries,
            controller: worker,
            deadline: now().unwrap() + 60,
            alive: Arc::new(AtomicBool::new(true)),
        });
        let mut notifications = Vec::new();
        serve_stream(&controller, |binding, prefetch| {
            notifications.push((binding.reference.clone(), prefetch));
            true
        })
        .unwrap();
        assert_eq!(
            notifications,
            [
                ("one".into(), Some(true)),
                ("one".into(), None),
                ("two".into(), None),
            ]
        );
    }

    #[test]
    fn controller_recovers_from_unfinished_authorize_and_retire_requests() {
        let (mut worker, controller) = UnixStream::pair().unwrap();
        let mut orphan = fixture();
        orphan.reference = "orphan".into();
        let authorize = serde_json::to_vec(&Control::Authorize {
            binding: orphan.clone(),
            prefetch: false,
        })
        .unwrap();
        let retire = serde_json::to_vec(&Control::Retire { binding: orphan }).unwrap();

        // A request missing only its terminator must still be discarded. A later
        // sender must not accidentally make this old authorization complete.
        worker.write_all(&[channel::REQUEST_START]).unwrap();
        worker.write_all(&authorize).unwrap();
        let first = fixture();
        write_record(
            &worker,
            &Control::Authorize {
                binding: first.clone(),
                prefetch: true,
            },
        )
        .unwrap();
        worker.write_all(&[channel::REQUEST_START]).unwrap();
        worker.write_all(&retire[..retire.len() / 2]).unwrap();
        write_record(&worker, &Control::Retire { binding: first }).unwrap();
        worker.shutdown(std::net::Shutdown::Write).unwrap();

        let mut notifications = Vec::new();
        serve_stream(&controller, |binding, prefetch| {
            notifications.push((binding.reference.clone(), prefetch));
            true
        })
        .unwrap();
        assert_eq!(
            notifications,
            [("one".into(), Some(true)), ("one".into(), None)]
        );
    }

    #[test]
    fn controller_requires_the_pinned_policy_recipe_worker_and_manager() {
        let key = Credentials::Nostr(Zeroizing::new("01".repeat(32)));
        let target = Target::new("http://127.0.0.1:1", "fixture", &key).unwrap();
        let binding = fixture();
        let policy = "c".repeat(64);
        let recipes = BTreeMap::from([(
            binding.reference.clone(),
            BTreeSet::from([binding.worker.clone()]),
        )]);
        assert!(permit(&target, &binding, &recipes, &policy));
        assert!(!permit(&target, &binding, &recipes, &"d".repeat(64)));
        for altered in [
            SecretBinding {
                worker: binding.manager.clone(),
                ..binding.clone()
            },
            SecretBinding {
                reference: "unknown".into(),
                ..binding.clone()
            },
            SecretBinding {
                manager: tixology_identity::public_key(&"04".repeat(32)).unwrap(),
                ..binding.clone()
            },
            SecretBinding {
                request_id: "unbound".into(),
                ..binding
            },
        ] {
            assert!(!permit(&target, &altered, &recipes, &policy));
        }
    }
}

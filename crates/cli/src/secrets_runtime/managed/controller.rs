use super::*;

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
    let mut reader = io::BufReader::new(&stream);
    while let Some(command) = read_record::<Control>(&mut reader)? {
        let (binding, authorize) = match command {
            Control::Authorize(binding) => (binding, true),
            Control::Retire(binding) => (binding, false),
        };
        let permitted = valid_recipient(&binding)
            && binding.manager == target.key
            && binding.deployment == target.deployment
            && binding.request_id == binding.recipient_key()
            && binding
                .recipient
                .as_ref()
                .is_some_and(|recipient| recipient.policy_digest == policy_sha256)
            && recipients
                .get(&binding.reference)
                .is_some_and(|keys| keys.contains(&binding.worker));
        let cutoff = Some(Instant::now() + Duration::from_secs(2));
        let approved = permitted
            && crate::recovery_budget::with_attempt(cutoff, |_| {
                update(target, &binding, authorize).is_ok()
            });
        let action = if authorize { "authorize" } else { "retire" };
        let request = format!("{action}:{}", binding.request_id);
        write_record(&stream, &ControlReply { request, approved })?;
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

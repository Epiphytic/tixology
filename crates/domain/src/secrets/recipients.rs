use super::{Deserialize, Failure, Operation, SecretBinding, SecretTransport, Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    binding: SecretBinding,
    previous: Option<String>,
}

struct Current {
    binding: SecretBinding,
    revoked: bool,
}

impl Operation<'_> {
    pub(crate) fn recipient_authority(
        &self,
        action: &str,
        transport: Option<SecretTransport<'_>>,
    ) -> Result<Value, Failure> {
        let Input { binding, previous } = self.parse()?;
        let participant = if action == "recipient-check" {
            &binding.worker
        } else {
            &binding.manager
        };
        if self.mechanism != Some("nostr")
            || !matches!(transport, Some(SecretTransport::Http { deployment }) if deployment == binding.deployment)
            || &self.req.principal != participant
            || binding.recipient.is_none()
            || binding.request_id != binding.recipient_key()
            || (action != "authorize-recipient" && previous.is_some())
        {
            return Err(Failure::forbidden());
        }
        if binding.expires_at > self.binding_scope(&binding)? {
            return Err(Failure::forbidden());
        }
        if action == "recipient-check" {
            self.check_recipient(&binding)?;
            return Ok(recipient_reply(&binding));
        }
        let current = self.current_recipient(&binding)?;
        match action {
            "recipient-status" => Ok(match current {
                Some(current) => json!({
                    "recipient": current.binding.recipient_key(),
                    "expires_at": current.binding.expires_at,
                    "state": if current.revoked || current.binding.expires_at <= self.req.now {
                        "inactive"
                    } else {
                        "active"
                    }
                }),
                None => json!({"recipient":null,"expires_at":null,"state":"absent"}),
            }),
            "authorize-recipient" => {
                self.register_recipient(&binding, &current, previous.as_deref())
            }
            "revoke-recipient" => self.revoke_recipient(&binding, current),
            _ => Err(Failure::internal()),
        }
    }

    pub(super) fn check_recipient(&self, binding: &SecretBinding) -> Result<i64, Failure> {
        match (binding.recipient.as_ref(), self.current_recipient(binding)?) {
            (None, None) => Ok(binding.expires_at),
            (Some(_), Some(current))
                if !current.revoked
                    && current.binding.expires_at > self.req.now
                    && binding.expires_at <= current.binding.expires_at
                    && same_scope(binding, &current.binding) =>
            {
                Ok(current.binding.expires_at)
            }
            _ => Err(Failure::forbidden()),
        }
    }

    fn current_recipient(&self, binding: &SecretBinding) -> Result<Option<Current>, Failure> {
        let current = self.query(
            "SELECT binding, revoked_at FROM scoped_secret_recipients
             WHERE ticket = ?1 AND lease_generation = ?2 AND reference = ?3 AND superseded_at IS NULL",
            &[json!(binding.ticket), json!(binding.lease_generation), json!(binding.reference)],
        )?;
        current
            .first()
            .map(|row| {
                let serialized = row["binding"].as_str().ok_or_else(Failure::internal)?;
                Ok(Current {
                    binding: serde_json::from_str(serialized).map_err(|_| Failure::internal())?,
                    revoked: !row["revoked_at"].is_null(),
                })
            })
            .transpose()
    }

    fn register_recipient(
        &self,
        binding: &SecretBinding,
        current: &Option<Current>,
        previous: Option<&str>,
    ) -> Result<Value, Failure> {
        if current
            .as_ref()
            .is_some_and(|current| !current.revoked && current.binding == *binding)
        {
            return Ok(recipient_reply(binding));
        }
        if current
            .as_ref()
            .map(|current| current.binding.recipient_key())
            != previous
        {
            return Err(Failure::new(409, "scoped recipient predecessor changed"));
        }
        let key = binding.recipient_key();
        if !self
            .query(
                "SELECT 1 FROM scoped_secret_recipients WHERE recipient = ?1",
                &[json!(key)],
            )?
            .is_empty()
        {
            return Err(Failure::new(
                409,
                "scoped recipient key was already registered",
            ));
        }
        if let Some(previous) = previous {
            self.query(
                "UPDATE scoped_secret_recipients SET superseded_at = ?2
                 WHERE recipient = ?1 AND superseded_at IS NULL",
                &[json!(previous), json!(self.req.now)],
            )?;
        }
        self.query(
            "INSERT INTO scoped_secret_recipients (recipient, ticket, lease_generation, reference, binding)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            &[json!(key), json!(binding.ticket), json!(binding.lease_generation), json!(binding.reference),
              json!(serde_json::to_string(binding).map_err(|_| Failure::internal())?)],
        )?;
        Ok(recipient_reply(binding))
    }

    fn revoke_recipient(
        &self,
        binding: &SecretBinding,
        current: Option<Current>,
    ) -> Result<Value, Failure> {
        if current.is_none_or(|current| current.binding != *binding) {
            return Err(Failure::forbidden());
        }
        self.query(
            "UPDATE scoped_secret_recipients SET revoked_at = coalesce(revoked_at, ?2)
             WHERE recipient = ?1 AND superseded_at IS NULL",
            &[json!(binding.recipient_key()), json!(self.req.now)],
        )?;
        Ok(json!({"recipient":binding.recipient_key(),"state":"revoked"}))
    }
}

fn recipient_reply(binding: &SecretBinding) -> Value {
    json!({"recipient":binding.recipient_key(),"expires_at":binding.expires_at,"state":"active"})
}

fn same_scope(left: &SecretBinding, right: &SecretBinding) -> bool {
    left.deployment == right.deployment
        && left.ticket == right.ticket
        && left.worker == right.worker
        && left.lease_generation == right.lease_generation
        && left.reference == right.reference
        && left.manager == right.manager
        && left.checkout_generation == right.checkout_generation
        && left.recipient == right.recipient
}

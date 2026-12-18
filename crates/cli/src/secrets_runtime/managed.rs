use super::*;

use serde::Deserialize;
use std::{
    collections::BTreeMap,
    os::{fd::RawFd, unix::net::UnixStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tixology_identity::SecretRecipient;

mod channel;
mod consumer;

pub(super) use channel::fence_inherited;
use channel::{Control, ControlReply, authorize, read_record, take_stream, write_record};
mod controller;

pub(super) use controller::controller;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    /// Run a private recipient under the supervisor's signing-only worker session
    #[arg(long, requires = "revision")]
    pub(super) managed: bool,
    /// Positive pinned work revision from the current assignment
    #[arg(long, requires = "managed", value_name = "WORK_REVISION")]
    pub(super) revision: Option<i64>,
    /// Owner-only version 1 JSON policy pinning the executable for each reference
    #[arg(long, requires = "managed", value_name = "FILE")]
    pub(super) consumer_policy: Option<PathBuf>,
    /// Inherited worker end of the controller's private Unix socket pair
    #[arg(long, requires = "managed", value_name = "FD")]
    pub(super) controller_fd: Option<RawFd>,
}

#[derive(Deserialize)]
struct Receipt {
    recipient: Option<String>,
    expires_at: Option<i64>,
    state: String,
}

impl Receipt {
    fn active_for(&self, binding: &SecretBinding) -> bool {
        self.state == "active"
            && self.recipient.as_deref() == Some(binding.recipient_key())
            && self.expires_at == Some(binding.expires_at)
    }
}

struct Entry {
    binding: SecretBinding,
    private_key: Zeroizing<String>,
    consumer: consumer::Consumer,
}

pub(super) struct Claim<'a> {
    target: &'a Target<'a>,
    entries: BTreeMap<String, Entry>,
    controller: UnixStream,
    deadline: i64,
    alive: Arc<AtomicBool>,
}

impl<'a> Claim<'a> {
    pub(super) fn prepare(
        target: &'a Target<'a>,
        ticket: &str,
        generation: &str,
        args: Args,
        alive: Arc<AtomicBool>,
    ) -> Output<Option<Self>> {
        let revision = args
            .revision
            .ok_or_else(|| input_error("expected claim revision"))?;
        if target.secret.is_some() || env::var_os("TIXOLOGY_SECRET_KEY").is_some() {
            return Err(input_error(
                "managed secrets require a signing-only worker session",
            ));
        }
        let cutoff = Instant::now() + Duration::from_secs(12);
        crate::recovery_budget::with_attempt(Some(cutoff), |_| {
            let references = supervision::managed_references(target, ticket, generation, revision)?;
            if references.is_empty() {
                return Ok(None);
            }
            let unavailable = || failure("required scoped secret configuration is unavailable");
            let policy = args.consumer_policy.as_deref().ok_or_else(unavailable)?;
            let (mut policy, policy_digest) = consumer::Policy::load(policy)?;
            let fd = args.controller_fd.ok_or_else(unavailable)?;
            let controller = take_stream(fd)?;
            controller
                .set_read_timeout(Some(Duration::from_secs(3)))
                .map_err(|_| unavailable())?;
            controller
                .set_write_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| unavailable())?;
            let mut claim = Self {
                target,
                entries: BTreeMap::new(),
                controller,
                deadline: i64::MAX,
                alive,
            };
            for reference in references {
                if !claim.live() || Instant::now() >= cutoff {
                    return Err(unavailable());
                }
                let consumer = policy
                    .consumers
                    .remove(&reference.reference)
                    .ok_or_else(unavailable)?;
                consumer.verify()?;
                let prefetch = consumer.prefetch;
                let private_key = Zeroizing::new(random_id()?);
                let key = tixology_identity::public_key(&private_key).map_err(|_| unavailable())?;
                let binding = SecretBinding {
                    deployment: target.deployment.clone(),
                    ticket: ticket.to_owned(),
                    worker: target.key.clone(),
                    lease_generation: generation.to_owned(),
                    reference: reference.reference.clone(),
                    manager: reference.manager,
                    checkout_generation: reference.checkout_generation,
                    request_id: key.clone(),
                    expires_at: reference.expires_at,
                    recipient: Some(SecretRecipient {
                        key,
                        revision,
                        policy_digest: policy_digest.clone(),
                    }),
                };
                if !valid_recipient(&binding) {
                    return Err(unavailable());
                }
                claim.deadline = claim.deadline.min(binding.expires_at);
                claim.entries.insert(
                    reference.reference,
                    Entry {
                        binding: binding.clone(),
                        private_key,
                        consumer,
                    },
                );
                let until = cutoff.min(Instant::now() + Duration::from_secs(3));
                if !authorize(&claim.controller, binding.clone(), prefetch, until)? {
                    return Err(failure(
                        "secret manager denied scoped recipient authorization",
                    ));
                }
                claim.confirm_binding(&binding)?;
            }
            Ok(Some(claim))
        })
    }

    pub(super) fn live(&self) -> bool {
        self.alive.load(Ordering::Acquire) && now().is_ok_and(|time| time < self.deadline)
    }

    fn confirm_binding(&self, binding: &SecretBinding) -> Output<()> {
        if !self.live() {
            return Err(failure("scoped secret session has ended"));
        }
        let cutoff = Some(Instant::now() + Duration::from_secs(2));
        let receipt: Receipt = crate::recovery_budget::with_attempt(cutoff, |_| {
            self.target
                .post("/secrets/recipient-check", json!({"binding":binding}))
        })?;
        if !receipt.active_for(binding) {
            return Err(failure("scoped recipient authority could not be verified"));
        }
        Ok(())
    }

    pub(super) fn confirm(&self) -> Output<()> {
        self.entries
            .values()
            .try_for_each(|entry| self.confirm_binding(&entry.binding))
    }

    pub(super) fn prefetch(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.consumer.prefetch)
            .map(|(name, _)| name.to_owned())
            .collect()
    }

    pub(super) fn matches(&self, binding: &SecretBinding) -> bool {
        self.entries.get(&binding.reference).is_some_and(|entry| {
            same_issuance_scope(binding, &entry.binding)
                && binding.expires_at == entry.binding.expires_at
        })
    }

    pub(super) fn request(&self, reference: &str, prefetch: bool) -> Output<SecretFrame> {
        let entry = self.entry(reference)?;
        if prefetch && !entry.consumer.prefetch {
            return Err(failure("scoped secret prefetch is not authorized"));
        }
        self.confirm_binding(&entry.binding)?;
        let mut binding = entry.binding.clone();
        binding.request_id = random_id()?;
        if prefetch {
            binding.request_id.insert_str(0, "preemptive-");
        }
        let bytes =
            serde_json::to_vec(&binding).map_err(|_| failure("invalid scoped secret request"))?;
        let event = sign_secret_event(
            &entry.private_key,
            false,
            &binding.manager,
            &bytes,
            "",
            now()?,
        )
        .map_err(|_| failure("could not sign scoped secret request"))?;
        Ok(SecretFrame::Request { binding, event })
    }

    fn entry(&self, reference: &str) -> Output<&Entry> {
        self.entries
            .get(reference)
            .ok_or_else(|| failure("secret reference is outside the active claim"))
    }

    pub(super) fn open(&self, frame: &SecretFrame) -> Output<bundle::Envelope> {
        if !self.live() || !self.matches(frame.binding()) {
            return Err(failure(
                "secret delivery does not match the active scoped recipient",
            ));
        }
        let entry = self.entry(&frame.binding().reference)?;
        bundle::open_as(
            self.target,
            frame,
            entry.binding.recipient_key(),
            &entry.private_key,
        )
    }

    pub(super) fn contains(&self, reference: &str) -> bool {
        self.entries.contains_key(reference)
    }

    pub(super) fn consume(&self, frame: &SecretFrame) -> Output<()> {
        let plain = self.open(frame)?;
        let bundle::Bundle::Value { value } = &plain.bundle else {
            return Err(failure("scoped recipients support stdin delivery only"));
        };
        let entry = self.entry(&plain.binding.reference)?;
        self.confirm_binding(&entry.binding)?;
        let cutoff = Some(Instant::now() + Duration::from_secs(2));
        let authority =
            crate::recovery_budget::with_attempt(cutoff, |_| self.target.check(&plain.binding))?;
        let next_check = std::cell::Cell::new(Instant::now() + Duration::from_secs(1));
        entry
            .consumer
            .run(value, authority.min(plain.expires_at), || {
                if !self.live() {
                    return false;
                }
                if Instant::now() >= next_check.get() {
                    next_check.set(Instant::now() + Duration::from_secs(1));
                    return self.confirm_binding(&entry.binding).is_ok();
                }
                true
            })
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        // Destroy all keys before any best-effort notice to the manager.
        let bindings: Vec<_> = std::mem::take(&mut self.entries)
            .into_values()
            .map(|entry| entry.binding)
            .collect();
        let deadline = Instant::now() + Duration::from_millis(500);
        for binding in bindings {
            if Instant::now() >= deadline {
                break;
            }
            let _ = self
                .controller
                .set_write_timeout(Some(Duration::from_millis(50)));
            let _ = write_record(&self.controller, &Control::Retire { binding });
        }
    }
}

fn hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_recipient(binding: &SecretBinding) -> bool {
    binding
        .recipient
        .as_ref()
        .is_some_and(|recipient| recipient.valid_for(&binding.worker, &binding.manager))
}

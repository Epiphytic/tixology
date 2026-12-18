use super::*;

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::BufRead,
    os::{
        fd::{FromRawFd, RawFd},
        unix::net::UnixStream,
    },
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tixology_identity::SecretRecipient;

mod consumer;
mod controller;

pub(super) use controller::controller;

#[derive(Debug, clap::Args)]
pub(crate) struct Args {
    #[arg(long, requires = "revision")]
    pub(super) managed: bool,
    #[arg(long, requires = "managed")]
    pub(super) revision: Option<i64>,
    #[arg(long, requires = "managed")]
    pub(super) consumer_policy: Option<PathBuf>,
    #[arg(long, requires = "managed")]
    pub(super) controller_fd: Option<RawFd>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Control {
    Authorize {
        binding: SecretBinding,
        prefetch: bool,
    },
    Retire {
        binding: SecretBinding,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ControlReply {
    request: String,
    approved: bool,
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
        let cutoff = Some(Instant::now() + Duration::from_secs(12));
        crate::recovery_budget::with_attempt(cutoff, |_| {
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
                if !claim.live() || cutoff.is_some_and(|until| Instant::now() >= until) {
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
                if !authorize(&claim.controller, binding.clone(), prefetch)? {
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

fn take_stream(fd: RawFd) -> Output<UnixStream> {
    let invalid = || failure("expected an inherited private secret controller connection");
    if fd <= libc::STDERR_FILENO {
        return Err(invalid());
    }
    // SAFETY: fcntl duplicates the supplied descriptor without accessing process memory.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, libc::STDERR_FILENO + 1) };
    if duplicate < 0 {
        return Err(invalid());
    }
    // SAFETY: F_DUPFD_CLOEXEC returned a new descriptor owned by this call.
    let stream = unsafe { UnixStream::from_raw_fd(duplicate) };
    let mut socket_type: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&socket_type) as libc::socklen_t;
    // SAFETY: Both output pointers are live and have the sizes required by SO_TYPE.
    let queried = unsafe {
        libc::getsockopt(
            duplicate,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut libc::c_int).cast(),
            &mut size,
        )
    };
    if queried != 0
        || socket_type != libc::SOCK_STREAM
        || !stream.peer_addr().map_err(|_| invalid())?.is_unnamed()
        || !stream.local_addr().map_err(|_| invalid())?.is_unnamed()
    {
        return Err(invalid());
    }
    // SAFETY: fcntl reads or updates descriptor flags without dereferencing memory.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(invalid());
    }
    Ok(stream)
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

const MAX_CONTROL: usize = 16_384;

fn read_record<T: serde::de::DeserializeOwned>(reader: &mut impl BufRead) -> Output<Option<T>> {
    let invalid = || failure("invalid secret controller message");
    let mut bytes = Vec::new();
    reader
        .take(MAX_CONTROL as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| invalid())?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > MAX_CONTROL || bytes.last() != Some(&b'\n') {
        return Err(invalid());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| invalid())
}

fn write_record(mut stream: &UnixStream, message: &impl Serialize) -> Output<()> {
    let invalid = || failure("invalid secret controller message");
    let mut bytes = serde_json::to_vec(message).map_err(|_| invalid())?;
    if bytes.len() >= MAX_CONTROL {
        return Err(invalid());
    }
    bytes.push(b'\n');
    stream.write_all(&bytes).map_err(|_| invalid())
}

fn authorize(stream: &UnixStream, binding: SecretBinding, prefetch: bool) -> Output<bool> {
    let request = binding.request_id.clone();
    write_record(stream, &Control::Authorize { binding, prefetch })?;
    let reply: ControlReply = read_record(&mut io::BufReader::new(stream))?
        .ok_or_else(|| failure("secret controller disconnected"))?;
    if reply.request == request {
        Ok(reply.approved)
    } else {
        Err(failure(
            "secret controller response did not match the active request",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{
        fd::{AsRawFd, IntoRawFd},
        unix::net::UnixDatagram,
    };

    #[test]
    fn controller_rejects_connected_unix_datagrams() {
        let (datagram, _peer) = UnixDatagram::pair().unwrap();
        let fd = datagram.into_raw_fd();
        assert!(take_stream(fd).is_err());
        // SAFETY: fs flags are queried without dereferencing any process pointer.
        assert!(unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0);
        // SAFETY: The test still owns its original descriptor.
        drop(unsafe { UnixDatagram::from_raw_fd(fd) });
    }

    #[test]
    fn controller_duplicates_the_stream_and_prevents_inheritance() {
        let (stream, mut peer) = UnixStream::pair().unwrap();
        let fd = stream.as_raw_fd();
        let duplicate = take_stream(fd).unwrap();
        assert_ne!(fd, duplicate.as_raw_fd());
        for descriptor in [fd, duplicate.as_raw_fd()] {
            // SAFETY: The stream objects own their descriptors. F_GETFD reads flags only.
            let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        }
        drop(duplicate);
        peer.write_all(b"ok").unwrap();
        let mut buffer = [0; 2];
        (&stream).read_exact(&mut buffer).unwrap();
        assert_eq!(&buffer, b"ok");
    }

    #[test]
    fn controller_frames_are_strict_and_bounded() {
        let mut unfamiliar = io::Cursor::new(b"{\"approved\":true,\"unexpected\":1}\n");
        assert!(read_record::<ControlReply>(&mut unfamiliar).is_err());
        let mut oversized = io::Cursor::new(vec![b'a'; MAX_CONTROL + 1]);
        assert!(read_record::<ControlReply>(&mut oversized).is_err());
    }
}

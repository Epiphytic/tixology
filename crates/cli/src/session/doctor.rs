use super::*;

#[derive(Clone, Copy)]
pub(crate) enum ProbeError {
    Incomplete,
    Invalid,
    Endpoint,
    TimedOut,
    Rejected,
    Profile,
    Target,
    Lease,
    Protocol,
}

pub(crate) struct Probe {
    signer: Signer,
    endpoint: Option<recovery::Endpoint>,
}

impl Probe {
    pub(crate) fn inherited(profile: &str) -> std::result::Result<Option<Self>, ProbeError> {
        if !active() {
            return Ok(None);
        }
        let socket = PathBuf::from(env::var_os(SOCKET).ok_or(ProbeError::Incomplete)?);
        let capability = Zeroizing::new(env::var(CAPABILITY).map_err(|_| ProbeError::Incomplete)?);
        let profile = keystore::profile_name(profile).map_err(|_| ProbeError::Invalid)?;
        if !socket.is_absolute()
            || capability.len() != 64
            || !capability.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(ProbeError::Invalid);
        }
        Ok(Some(Self {
            signer: Signer {
                socket,
                capability,
                profile: Some(profile.to_owned()),
                public_key: String::new(),
            },
            endpoint: None,
        }))
    }

    fn exchange(
        &mut self,
        action: Action,
        end: Instant,
    ) -> std::result::Result<Option<Zeroizing<String>>, ProbeError> {
        let deadline = end.min(Instant::now() + Duration::from_millis(500));
        if deadline <= Instant::now() {
            return Err(ProbeError::TimedOut);
        }
        let (stream, endpoint) = recovery::connect_once(&self.signer.socket, self.endpoint)
            .map_err(|_| ProbeError::Endpoint)?;
        self.endpoint = Some(endpoint);
        let frame = encode_frame(&Outbound {
            capability: &self.signer.capability,
            profile: self.signer.profile.as_deref(),
            action: &action,
        })
        .map_err(|_| ProbeError::Protocol)?;
        let result = write_encoded(&stream, deadline, &frame)
            .and_then(|()| {
                read_encoded_with::<std::result::Result<Option<String>, String>>(&stream, || {
                    read_ready(&stream, deadline)
                })
            })
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ProbeError::TimedOut,
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => ProbeError::Protocol,
                _ => ProbeError::Endpoint,
            })?;
        match result {
            Ok(value) => Ok(value.map(Zeroizing::new)),
            Err(error) => {
                let error = Zeroizing::new(error);
                let kind = match error.as_str() {
                    "invalid signing session capability" => ProbeError::Rejected,
                    "profile does not match the active signing session" => ProbeError::Profile,
                    "request target does not match the signing session project" => {
                        ProbeError::Target
                    }
                    text if text == missing_lease().1.to_string() => ProbeError::Lease,
                    _ => ProbeError::Protocol,
                };
                Err(kind)
            }
        }
    }

    pub(crate) fn key(
        &mut self,
        end: Instant,
    ) -> std::result::Result<Zeroizing<String>, ProbeError> {
        let key = self
            .exchange(Action::PublicKey, end)?
            .ok_or(ProbeError::Protocol)?;
        nostr_public_key(&key).map_err(|_| ProbeError::Protocol)?;
        Ok(key)
    }

    pub(crate) fn check(
        &mut self,
        target: &Target,
        claim: Option<&str>,
        end: Instant,
    ) -> std::result::Result<(), ProbeError> {
        let lease = claim
            .map(|claim| keystore::lease_entry(&target.origin, &target.project, claim))
            .transpose()
            .map_err(|_| ProbeError::Invalid)?;
        match self.exchange(
            Action::Check {
                target: target.url.to_string(),
                lease,
            },
            end,
        )? {
            None => Ok(()),
            Some(_) => Err(ProbeError::Protocol),
        }
    }

    pub(crate) fn sign_read(
        &mut self,
        url: &Url,
        end: Instant,
    ) -> std::result::Result<Zeroizing<String>, ProbeError> {
        let header = self
            .exchange(
                Action::Sign {
                    url: url.to_string(),
                    method: "GET".to_owned(),
                    body: Vec::new(),
                },
                end,
            )?
            .ok_or(ProbeError::Protocol)?;
        if !header.starts_with("Nostr ") || header.len() > 4096 {
            return Err(ProbeError::Protocol);
        }
        Ok(header)
    }
}

// A fast broker can close immediately after writing its frame. Polling still
// lets the doctor read those buffered bytes on macOS.
fn read_ready(stream: &UnixStream, deadline: Instant) -> io::Result<()> {
    let timeout = remaining(deadline)?.as_millis().max(1) as libc::c_int;
    let mut descriptor = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: descriptor is live and the call evaluates exactly one entry.
    match unsafe { libc::poll(&mut descriptor, 1, timeout) } {
        0 => Err(io::ErrorKind::TimedOut.into()),
        -1 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

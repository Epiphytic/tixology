use super::*;
use socket2::{SockRef, TcpKeepalive};
use std::{
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    time::Instant,
};
use tungstenite::{
    Error as SocketError, HandshakeError,
    client::IntoClientRequest,
    error::ProtocolError,
    protocol::{WebSocketConfig, frame::coding::CloseCode},
};

const ATTEMPT_LIMIT: Duration = Duration::from_secs(3);
const STABLE_CONNECTION: Duration = Duration::from_secs(1);

type Output<T> = std::result::Result<T, CliError>;
pub(super) type WatchSocket = tungstenite::WebSocket<MaybeTlsStream<WatchStream>>;

pub(super) struct Recovery {
    operation: &'static str,
    outage: Option<Outage>,
}

struct Outage {
    started: Instant,
    delay: Duration,
    reason: &'static str,
    deadline: Instant,
    error: CliError,
}

impl Recovery {
    pub(super) fn new(operation: &'static str) -> Self {
        Self {
            operation,
            outage: None,
        }
    }

    pub(super) fn deadline(&self, started: Instant) -> Instant {
        self.active_deadline().unwrap_or_else(|| {
            if recovery_budget::duration().is_zero() {
                started + ATTEMPT_LIMIT
            } else {
                recovery_budget::deadline(started)
            }
        })
    }

    pub(super) fn active_deadline(&self) -> Option<Instant> {
        self.outage.as_ref().map(|outage| outage.deadline)
    }

    pub(super) fn receive_deadline(&self, deadline: Option<Instant>) -> Option<Instant> {
        recovery_budget::with_attempt(deadline, |limit| limit)
    }

    pub(super) fn probation(&self) -> Option<Instant> {
        self.active_deadline()
            .map(|deadline| (Instant::now() + STABLE_CONNECTION).min(deadline))
    }

    pub(super) fn recovered(&mut self) {
        if let Some(outage) = self.outage.take() {
            execution_trace::recovery_event(
                self.operation,
                outage.reason,
                outage.started.elapsed(),
                "recovered",
            );
        }
    }

    pub(super) fn ensure_time(&mut self) -> Output<()> {
        if self
            .outage
            .as_ref()
            .is_some_and(|outage| Instant::now() >= outage.deadline)
        {
            let outage = self.outage.take().unwrap();
            execution_trace::recovery_event(
                self.operation,
                outage.reason,
                outage.started.elapsed(),
                "exhausted",
            );
            return Err(outage.error);
        }
        if self
            .receive_deadline(None)
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return self.terminal(
                Instant::now(),
                "timeout",
                unknown_outcome("caller recovery deadline expired"),
                "exhausted",
            );
        }
        Ok(())
    }

    pub(super) fn retry(
        &mut self,
        started: Instant,
        reason: &'static str,
        error: CliError,
    ) -> Output<()> {
        if error.0 != 3 {
            return self.terminal(started, reason, error, "permanent");
        }
        self.back_off(started, reason, error, Duration::ZERO)
    }

    pub(super) fn handshake(&mut self, started: Instant, error: AttemptFailure) -> Output<()> {
        match error {
            AttemptFailure::Terminal { error, .. } => {
                self.terminal(started, "handshake", error, "permanent")
            }
            AttemptFailure::Transient(error) => {
                self.back_off(started, error.reason, error.error, error.retry_after)
            }
        }
    }

    pub(super) fn terminal(
        &mut self,
        started: Instant,
        reason: &'static str,
        error: CliError,
        outcome: &'static str,
    ) -> Output<()> {
        let started = self.outage.take().map_or(started, |outage| outage.started);
        execution_trace::recovery_event(self.operation, reason, started.elapsed(), outcome);
        Err(error)
    }

    pub(super) fn back_off(
        &mut self,
        started: Instant,
        reason: &'static str,
        error: CliError,
        retry_after: Duration,
    ) -> Output<()> {
        let delay = self
            .outage
            .as_ref()
            .map_or(Duration::from_millis(100), |outage| {
                (outage.delay * 2).min(Duration::from_secs(2))
            });
        let deadline = self
            .active_deadline()
            .unwrap_or_else(|| recovery_budget::deadline(started));
        let started = self
            .outage
            .as_ref()
            .map_or(started, |outage| outage.started);
        self.outage = Some(Outage {
            started,
            deadline,
            delay,
            reason,
            error,
        });
        self.ensure_time()?;
        let mut entropy = [0; 2];
        let _ = getrandom::fill(&mut entropy);
        let range = (delay.as_millis() / 2) as u64;
        let jittered =
            Duration::from_millis(range + u64::from(u16::from_ne_bytes(entropy)) % range);
        let remaining = deadline.saturating_duration_since(Instant::now());
        let delay = jittered.max(retry_after).min(remaining);
        if delay < remaining {
            execution_trace::recovery_event(self.operation, reason, started.elapsed(), "retrying");
        }
        execution_trace::wait_backoff(
            delay.min(deadline.saturating_duration_since(Instant::now())),
        );
        self.ensure_time()
    }
}

pub(super) struct WatchStream {
    pub(super) tcp: TcpStream,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
}

impl Read for WatchStream {
    fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
        if let Some(deadline) = self.read_deadline {
            let remaining = time_left(deadline).map_err(|_| io::ErrorKind::WouldBlock)?;
            self.tcp.set_read_timeout(Some(remaining))?;
            return self.tcp.read(data).map_err(|error| {
                if error.kind() == io::ErrorKind::TimedOut {
                    io::ErrorKind::WouldBlock.into()
                } else {
                    error
                }
            });
        }
        self.tcp.read(data)
    }
}

impl Write for WatchStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(deadline) = self.write_deadline {
            self.tcp.set_write_timeout(Some(time_left(deadline)?))?;
        }
        self.tcp.write(data).map_err(|error| {
            if error.kind() == io::ErrorKind::WouldBlock {
                io::ErrorKind::TimedOut.into()
            } else {
                error
            }
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

fn time_left(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "watch deadline expired",
        ));
    }
    Ok(remaining)
}

fn stream_mut(socket: &mut WatchSocket) -> &mut WatchStream {
    match socket.get_mut() {
        MaybeTlsStream::Plain(stream) => stream,
        MaybeTlsStream::Rustls(tls) => &mut tls.sock,
        _ => unreachable!("watch connects with TCP or rustls"),
    }
}

fn connect_tcp(url: &Url, deadline: Instant) -> std::result::Result<TcpStream, SocketError> {
    let host = url.host().ok_or(tungstenite::error::UrlError::NoHostName)?;
    let port = url
        .port_or_known_default()
        .ok_or(tungstenite::error::UrlError::NoHostName)?;
    let addresses = match host {
        Host::Ipv4(ip) => vec![SocketAddr::new(ip.into(), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new(ip.into(), port)],
        Host::Domain(host) => {
            let host = host.to_owned();
            let (send, receive) = std::sync::mpsc::sync_channel(1);
            std::thread::Builder::new().spawn(move || {
                let result = (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|iter| iter.collect());
                let _ = send.send(result);
            })?;
            receive.recv_timeout(time_left(deadline)?).map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "watch DNS lookup timed out")
            })??
        }
    };
    let mut last = io::Error::other("watch host resolved to no addresses");
    for address in addresses {
        match TcpStream::connect_timeout(&address, time_left(deadline)?) {
            Ok(tcp) => {
                tcp.set_nodelay(true)?;
                configure_watch_keepalive(&tcp)?;
                return Ok(tcp);
            }
            Err(error) => last = error,
        }
    }
    Err(last.into())
}

pub(super) fn configure_watch_keepalive(tcp: &TcpStream) -> io::Result<()> {
    let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(30));
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let keepalive = keepalive
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    SockRef::from(tcp).set_tcp_keepalive(&keepalive)
}

fn transient_error(error: &SocketError) -> bool {
    match error {
        SocketError::Http(response) => {
            retry::Transient::status(response.status(), response.headers()).is_some()
        }
        SocketError::Io(error) => !matches!(
            error.kind(),
            io::ErrorKind::InvalidData
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::PermissionDenied
        ),
        SocketError::ConnectionClosed
        | SocketError::Protocol(
            ProtocolError::HandshakeIncomplete | ProtocolError::ResetWithoutClosingHandshake,
        ) => true,
        _ => false,
    }
}

fn socket_error(error: SocketError) -> CliError {
    let transient = transient_error(&error);
    if let SocketError::Http(response) = error {
        let status = response.status();
        return if transient {
            unknown_outcome(format!("watch HTTP {status}"))
        } else {
            failure(format!("HTTP {status}"))
        };
    }
    if transient {
        unknown_outcome(error)
    } else {
        failure(error)
    }
}

fn handshake_error(error: SocketError) -> AttemptFailure {
    if let SocketError::Http(response) = &error
        && let Some(interruption) = retry::Transient::status(response.status(), response.headers())
    {
        return AttemptFailure::Transient(interruption);
    }
    let error = socket_error(error);
    if error.0 == 3 {
        return AttemptFailure::Transient(retry::Transient {
            reason: "handshake",
            retry_after: Duration::ZERO,
            not_sent: true,
            error,
        });
    }
    error.into()
}

pub(super) fn connect_watch(
    request: Request,
    url: Url,
    credentials: &Credentials,
) -> Output<WatchSocket> {
    connect_watch_until(
        &request,
        &url,
        credentials,
        Recovery::new("watch").deadline(Instant::now()),
    )
    .map_err(|error| match error {
        AttemptFailure::Terminal { error, .. } => error,
        AttemptFailure::Transient(error) => error.error,
    })
}

pub(super) fn connect_watch_until(
    request: &Request,
    http_url: &Url,
    credentials: &Credentials,
    deadline: Instant,
) -> std::result::Result<WatchSocket, AttemptFailure> {
    // Authenticate the original HTTP upgrade target, including its query.
    let mut url = http_url.clone();
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme)
        .map_err(|_| input_error("invalid WebSocket URL"))?;
    let deadline = deadline.min(Instant::now() + ATTEMPT_LIMIT);
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_BODY))
        .max_frame_size(Some(MAX_BODY));

    let attempt = |nonce: Option<&str>| {
        let mut outgoing = url.as_str().into_client_request().map_err(input_error)?;
        credentials.headers_with_nonce(request, http_url, outgoing.headers_mut(), nonce)?;
        let clock = Clock::start();
        let result = connect_tcp(&url, deadline).and_then(|tcp| {
            let stream = WatchStream {
                tcp,
                read_deadline: Some(deadline),
                write_deadline: Some(deadline),
            };
            let connector = match credentials {
                Credentials::X509(tls) => Some(tungstenite::Connector::Rustls(tls.socket.clone())),
                _ => None,
            };
            tungstenite::client_tls_with_config(outgoing, stream, Some(config), connector).map_err(
                |error| match error {
                    HandshakeError::Failure(error) => error,
                    HandshakeError::Interrupted(_) => {
                        io::Error::new(io::ErrorKind::TimedOut, "watch handshake timed out").into()
                    }
                },
            )
        });
        let (status, code) = match &result {
            Ok((_, response)) => (Some(response.status().as_u16()), 0),
            Err(error) => {
                let status = match error {
                    SocketError::Http(response) => Some(response.status().as_u16()),
                    _ => None,
                };
                (status, if transient_error(error) { 3 } else { 1 })
            }
        };
        execution_trace::request(request, clock, status, code, nonce.is_some());
        Ok::<_, CliError>(result)
    };
    let result = attempt(None)?;
    let result = if let Err(SocketError::Http(response)) = &result
        && let Some(nonce) = resource_challenge(credentials, response.status(), response.headers())
    {
        attempt(Some(nonce))?
    } else {
        result
    };
    let (mut socket, _) = result.map_err(handshake_error)?;
    time_left(deadline).map_err(|_| AttemptFailure::Transient(retry::Transient::expired()))?;
    let stream = stream_mut(&mut socket);
    stream.read_deadline = None;
    stream.write_deadline = None;
    stream.tcp.set_read_timeout(None).map_err(failure)?;
    stream.tcp.set_write_timeout(None).map_err(failure)?;
    Ok(socket)
}

pub(super) enum WatchEvent {
    Text(tungstenite::Utf8Bytes),
    Activity,
    Idle,
    Closed,
}

pub(super) fn read_watch(
    socket: &mut WatchSocket,
    deadline: Option<Instant>,
    clock: Clock,
) -> Output<WatchEvent> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        return Ok(WatchEvent::Idle);
    }
    let stream = stream_mut(socket);
    stream.read_deadline = deadline;
    stream.write_deadline = deadline.map(|deadline| deadline.min(Instant::now() + ATTEMPT_LIMIT));
    stream.tcp.set_read_timeout(None).map_err(failure)?;
    stream
        .tcp
        .set_write_timeout(Some(ATTEMPT_LIMIT))
        .map_err(failure)?;
    let received = socket.read();
    // Only a read timeout at our scheduled wakeup is an idle socket.
    if let Err(SocketError::Io(ref error)) = received
        && deadline.is_some()
        && error.kind() == io::ErrorKind::WouldBlock
    {
        return Ok(WatchEvent::Idle);
    }
    execution_trace::wait_message(clock, &received);
    match received.map_err(socket_error)? {
        Message::Text(text) => Ok(WatchEvent::Text(text)),
        Message::Ping(_) => {
            let flush_by = Instant::now() + ATTEMPT_LIMIT;
            stream_mut(socket).write_deadline =
                Some(deadline.map_or(flush_by, |deadline| deadline.min(flush_by)));
            socket.flush().map_err(|error| {
                execution_trace::socket_wait_outcome(clock, "disconnected");
                socket_error(error)
            })?;
            Ok(WatchEvent::Activity)
        }
        Message::Close(frame) => {
            // The reader queued a close reply. Bound the acknowledgement even on
            // healthy subscriptions and never let it replace the peer's close code.
            let flush_by = Instant::now() + Duration::from_millis(100);
            stream_mut(socket).write_deadline =
                Some(deadline.map_or(flush_by, |deadline| deadline.min(flush_by)));
            let _ = socket.flush();
            match frame.map(|frame| frame.code) {
                None | Some(CloseCode::Normal) => Ok(WatchEvent::Closed),
                Some(code) if u16::from(code) == 4003 => {
                    Err(failure("subscription authority ended"))
                }
                Some(code) if matches!(u16::from(code), 1001 | 1011..=1014 | 4011 | 4013) => Err(
                    unknown_outcome(format!("watch closed with code {}", u16::from(code))),
                ),
                Some(code) => Err(failure(format!(
                    "watch closed with code {}",
                    u16::from(code)
                ))),
            }
        }
        Message::Binary(_) => Err(failure("expected a JSON text event")),
        Message::Pong(_) | Message::Frame(_) => Ok(WatchEvent::Activity),
    }
}

pub(super) fn watch(request: Request, url: Url, credentials: &Credentials) -> Output<()> {
    drive_watch(&mut io::stdout().lock(), |deadline| {
        let mut socket = connect_watch_until(&request, &url, credentials, deadline)?;
        Ok(move |deadline, clock| read_watch(&mut socket, deadline, clock))
    })
}

fn drive_watch<R>(
    output: &mut impl Write,
    mut subscribe: impl FnMut(Instant) -> std::result::Result<R, AttemptFailure>,
) -> Output<()>
where
    R: FnMut(Option<Instant>, Clock) -> Output<WatchEvent>,
{
    let mut recovery = Recovery::new("watch");
    loop {
        let started = Instant::now();
        let mut read = match subscribe(recovery.deadline(started)) {
            Ok(socket) => socket,
            Err(error) => {
                recovery.handshake(started, error)?;
                continue;
            }
        };
        let mut clock = Clock::start();
        let mut probation = recovery.probation();
        loop {
            match read(recovery.receive_deadline(probation), clock) {
                Ok(WatchEvent::Text(text)) => {
                    let event: Value = serde_json::from_str(text.as_str()).map_err(failure)?;
                    recovery.ensure_time()?;
                    recovery.recovered();
                    probation = None;
                    writeln!(output, "{event}").map_err(failure)?;
                    output.flush().map_err(failure)?;
                    clock = Clock::start();
                }
                Ok(WatchEvent::Activity) => {}
                Ok(WatchEvent::Idle) => {
                    recovery.ensure_time()?;
                    recovery.recovered();
                    probation = None;
                }
                Ok(WatchEvent::Closed) if probation.is_none() => return Ok(()),
                result => {
                    let error = result
                        .err()
                        .unwrap_or_else(|| unknown_outcome("watch closed before recovery"));
                    drop(read);
                    recovery.retry(Instant::now(), "disconnected", error)?;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn watch_reopens_after_an_abrupt_close_and_writes_the_next_event() {
        let mut output = Vec::new();
        let mut scripts = VecDeque::from([
            vec![Err(socket_error(SocketError::Protocol(
                ProtocolError::ResetWithoutClosingHandshake,
            )))],
            vec![
                Ok(WatchEvent::Text(r#"{"status":"ready"}"#.into())),
                Ok(WatchEvent::Closed),
            ],
        ]);
        drive_watch(&mut output, |_| {
            let mut frames = scripts
                .pop_front()
                .expect("unexpected subscription")
                .into_iter();
            Ok(move |_, _| frames.next().expect("unexpected read"))
        })
        .unwrap();
        assert_eq!(output, b"{\"status\":\"ready\"}\n");
    }

    #[test]
    fn watch_retries_a_temporary_upgrade_failure_but_never_retries_denial() {
        let mut statuses = [503, 403].into_iter();
        let result = drive_watch(&mut Vec::new(), |_| {
            let status = statuses.next().expect("unexpected third handshake");
            let error = SocketError::Http(Box::new(
                http::Response::builder().status(status).body(None).unwrap(),
            ));
            Err::<fn(Option<Instant>, Clock) -> Output<WatchEvent>, _>(handshake_error(error))
        });
        let (code, error) = result.unwrap_err();
        assert_eq!(code, 1);
        assert!(error.to_string().contains("403"));
        assert_eq!(statuses.next(), None);
    }

    #[test]
    fn watch_reuses_one_deadline_across_upgrades_that_disconnect_immediately() {
        let mut reconnect_deadline = None;
        let mut attempts = 0;
        let result = drive_watch(&mut Vec::new(), |current| {
            attempts += 1;
            if attempts == 2 {
                reconnect_deadline = Some(current);
            }
            if attempts == 3 {
                assert_eq!(reconnect_deadline, Some(current));
                return Err(failure("fixture stops after checking deadline").into());
            }
            Ok(|_, _| Err(unknown_outcome("disconnected")))
        });
        assert!(result.unwrap_err().1.to_string().contains("fixture stops"));
        assert_eq!(attempts, 3);
    }

    #[test]
    fn persistent_disconnect_stops_at_the_original_deadline() {
        let started = Instant::now() - recovery_budget::duration() + Duration::from_millis(20);
        let mut recovery = Recovery::new("watch");
        let result = recovery.retry(started, "disconnected", unknown_outcome("last disconnect"));
        assert!(
            result
                .unwrap_err()
                .1
                .to_string()
                .contains("last disconnect")
        );
        assert!(started.elapsed() >= recovery_budget::duration());
    }
}

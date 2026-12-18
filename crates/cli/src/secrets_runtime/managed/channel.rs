use super::*;

use serde::{Deserialize, Serialize};
use std::{io::BufRead, os::fd::FromRawFd};

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Control {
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
pub(super) struct ControlReply {
    pub(super) request: String,
    pub(super) approved: bool,
}

pub(super) fn take_stream(fd: RawFd) -> Output<UnixStream> {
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
    fence_inherited(fd)?;
    Ok(stream)
}

pub(in crate::secrets_runtime) fn fence_inherited(fd: RawFd) -> Output<()> {
    let invalid = || failure("expected an inherited private secret controller connection");
    if fd <= libc::STDERR_FILENO {
        return Err(invalid());
    }
    // SAFETY: fcntl reads or updates descriptor flags without dereferencing memory.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(invalid());
    }
    Ok(())
}

const MAX_CONTROL: usize = 16_384;
const MAX_RESYNC: u64 = 4 * MAX_CONTROL as u64;
pub(super) const REQUEST_START: u8 = 0x1e;

pub(super) fn read_record<T: serde::de::DeserializeOwned>(
    reader: &mut impl BufRead,
) -> Output<Option<T>> {
    let invalid = || failure("invalid secret controller message");
    let mut input = reader.take(MAX_RESYNC);
    let mut line = Vec::new();
    let mut started = false;
    for byte in input.by_ref().bytes() {
        match byte.map_err(|_| invalid())? {
            REQUEST_START => {
                // The next writer can replace an incomplete frame. Starting
                // a new frame cannot supply the old frame's newline terminator.
                line.clear();
                started = true;
            }
            b'\n' if started => {
                if let Ok(request) = serde_json::from_slice(&line) {
                    return Ok(Some(request));
                }
                started = false;
            }
            byte if started && line.len() < MAX_CONTROL - 2 => line.push(byte),
            _ => started = false,
        }
    }
    if input.limit() == 0 {
        return Err(invalid());
    }
    Ok(None)
}

pub(super) fn write_record(stream: &UnixStream, message: &Control) -> Output<()> {
    write_frame(stream, REQUEST_START, message)
}

fn write_frame(mut stream: &UnixStream, start: u8, message: &impl Serialize) -> Output<()> {
    let invalid = || failure("invalid secret controller message");
    let mut bytes = vec![start];
    serde_json::to_writer(&mut bytes, message).map_err(|_| invalid())?;
    if bytes.len() >= MAX_CONTROL {
        return Err(invalid());
    }
    bytes.push(b'\n');
    stream.write_all(&bytes).map_err(|_| invalid())
}

pub(super) fn authorize(
    mut stream: &UnixStream,
    binding: SecretBinding,
    prefetch: bool,
    deadline: Instant,
) -> Output<bool> {
    let request = binding.request_id.clone();
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(failure)?;
    write_record(stream, &Control::Authorize { binding, prefetch })?;
    let mut line = Vec::new();
    let mut byte = [0];
    for _ in 0..MAX_CONTROL {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(failure)?;
        stream
            .read_exact(&mut byte)
            .map_err(|_| failure("secret controller did not confirm authorization"))?;
        if byte[0] == b'\n' {
            if let Ok(reply) = serde_json::from_slice::<ControlReply>(&line)
                && reply.request == request
            {
                remaining(deadline)?;
                return Ok(reply.approved);
            }
            line.clear();
        } else {
            line.push(byte[0]);
        }
    }
    Err(failure("secret controller response exceeded its limit"))
}

pub(super) fn report(stream: &UnixStream, reply: &ControlReply) -> Output<()> {
    // A prior claimant may have timed out halfway through the previous line.
    // A fresh boundary prevents its unread suffix from prefixing the new reply.
    write_frame(stream, b'\n', reply)
}

fn remaining(deadline: Instant) -> Output<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| {
            failure("secret controller did not confirm authorization before its deadline")
        })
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

    fn binding(request: &str) -> SecretBinding {
        SecretBinding {
            deployment: "fixture".into(),
            ticket: "fixture".into(),
            worker: "fixture".into(),
            lease_generation: "fixture".into(),
            reference: "fixture".into(),
            manager: "fixture".into(),
            checkout_generation: "fixture".into(),
            request_id: request.into(),
            expires_at: 1,
            recipient: None,
        }
    }

    #[test]
    fn controller_skips_late_approval_after_the_previous_reader_timed_out_mid_record() {
        let (worker, mut controller) = UnixStream::pair().unwrap();
        controller.write_all(b"\n{\"request\":\"late").unwrap();
        let first = Instant::now() + Duration::from_millis(50);
        assert!(authorize(&worker, binding("late"), false, first).is_err());

        controller.write_all(b"\",\"approved\":true}\n").unwrap();
        report(
            &controller,
            &ControlReply {
                request: "another-late".into(),
                approved: true,
            },
        )
        .unwrap();
        report(
            &controller,
            &ControlReply {
                request: "current".into(),
                approved: false,
            },
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(!authorize(&worker, binding("current"), false, deadline).unwrap());

        report(
            &controller,
            &ControlReply {
                request: "next".into(),
                approved: true,
            },
        )
        .unwrap();
        assert!(authorize(&worker, binding("next"), false, deadline).unwrap());
    }

    #[test]
    fn a_trickled_controller_record_does_not_extend_the_deadline() {
        let (worker, mut controller) = UnixStream::pair().unwrap();
        let sender = std::thread::spawn(move || {
            for byte in b"\n{\"request\":\"current\",\"approved\":true}\n" {
                if controller.write_all(&[*byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(8));
            }
        });
        let start = Instant::now();
        let result = authorize(
            &worker,
            binding("current"),
            false,
            start + Duration::from_millis(60),
        );
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_millis(220));
        drop(worker);
        sender.join().unwrap();
    }

    #[test]
    fn controller_frames_are_strict_and_bounded() {
        let mut input = vec![REQUEST_START];
        input.extend_from_slice(b"{\"approved\":true,\"unexpected\":1}\n");
        input.push(REQUEST_START);
        input.extend(std::iter::repeat_n(b'a', MAX_CONTROL));
        input.push(REQUEST_START);
        input.extend_from_slice(b"{\"request\":\"current\",\"approved\":false}\n");
        let mut reader = io::Cursor::new(input);
        let reply = read_record::<ControlReply>(&mut reader).unwrap().unwrap();
        assert_eq!(reply.request, "current");
        assert!(!reply.approved);
        assert!(read_record::<ControlReply>(&mut reader).unwrap().is_none());

        let mut garbled = io::Cursor::new(vec![b'a'; MAX_RESYNC as usize + 1]);
        assert!(read_record::<ControlReply>(&mut garbled).is_err());
        assert_eq!(garbled.position(), MAX_RESYNC);
    }
}

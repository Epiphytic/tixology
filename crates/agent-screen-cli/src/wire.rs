use std::{
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    path::Path,
    time::Instant,
};

use serde::{Serialize, de::DeserializeOwned};
use socket2::{Domain, SockAddr, Socket, Type};

use crate::{Error, MESSAGE_BYTES, Result};

pub(crate) fn connect(path: &Path, deadline: Instant) -> Result<UnixStream> {
    let address = SockAddr::unix(path).map_err(|_| Error::Invalid)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None).map_err(|_| Error::Unavailable)?;
    socket
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    if let Err(error) = socket.connect(&address) {
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(Error::Unavailable);
        }
        wait(&socket, libc::POLLOUT, deadline)?;
        if socket
            .take_error()
            .map_err(|_| Error::Unavailable)?
            .is_some()
        {
            return Err(Error::Unavailable);
        }
    }
    let descriptor: OwnedFd = socket.into();
    Ok(descriptor.into())
}

pub(crate) fn read_proof(mut input: impl Read + AsRawFd, deadline: Instant) -> Result<Vec<u8>> {
    let descriptor = input.as_raw_fd();
    // SAFETY: The reader owns a live descriptor for the duration of this call.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(Error::Unavailable);
    }
    let _restore = RestoreFlags(descriptor, flags);
    let mut proof = Vec::new();
    let mut chunk = [0u8; 4096];
    while Instant::now() < deadline {
        match input.read(&mut chunk) {
            Ok(0) => return Ok(proof),
            Ok(size) if proof.len() + size <= MESSAGE_BYTES => {
                proof.extend_from_slice(&chunk[..size])
            }
            Ok(_) => return Err(Error::Invalid),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait(&input, libc::POLLIN, deadline)?
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    Err(Error::Unavailable)
}

struct RestoreFlags(RawFd, libc::c_int);

impl Drop for RestoreFlags {
    fn drop(&mut self) {
        // SAFETY: The reader's descriptor remains live until after this guard.
        unsafe { libc::fcntl(self.0, libc::F_SETFL, self.1) };
    }
}

pub(crate) fn read<T: DeserializeOwned>(stream: &mut UnixStream, deadline: Instant) -> Result<T> {
    let mut input = Vec::new();
    let mut chunk = [0u8; 4096];
    while Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Error::Unavailable),
            Ok(size) => {
                let bytes = &chunk[..size];
                if input.len() + size > MESSAGE_BYTES {
                    return Err(Error::Invalid);
                }
                input.extend_from_slice(bytes);
                if let Some(position) = bytes.iter().position(|&byte| byte == b'\n') {
                    if position != size - 1 {
                        return Err(Error::Invalid);
                    }
                    return serde_json::from_slice(&input).map_err(|_| Error::Invalid);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait(stream, libc::POLLIN, deadline)?
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    Err(Error::Unavailable)
}

pub(crate) fn write(
    stream: &mut UnixStream,
    value: &impl Serialize,
    deadline: Instant,
) -> Result<()> {
    let mut output = serde_json::to_vec(value).map_err(|_| Error::Invalid)?;
    if output.len() >= MESSAGE_BYTES {
        return Err(Error::Invalid);
    }
    output.push(b'\n');
    let mut pending = output.as_slice();
    while !pending.is_empty() {
        if Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        match stream.write(pending) {
            Ok(0) => return Err(Error::Unavailable),
            Ok(size) => pending = &pending[size..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait(stream, libc::POLLOUT, deadline)?
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    Ok(())
}

fn wait(descriptor: &impl AsRawFd, events: libc::c_short, deadline: Instant) -> Result<()> {
    let mut descriptor = libc::pollfd {
        fd: descriptor.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::Unavailable);
        }
        let millis = remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
        // SAFETY: Poll receives a writable, initialized descriptor.
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result > 0 {
            return Ok(());
        }
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(Error::Unavailable);
        }
    }
}

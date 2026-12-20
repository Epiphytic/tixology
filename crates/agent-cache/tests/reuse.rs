use sha2::{Digest, Sha256};
use std::io::{self, Read};
use tixology_agent_cache::*;

fn key() -> Key<'static> {
    Key {
        project: "project-a",
        trust_domain: "trusted",
        architecture: "arm64",
        toolchain: [1; 32],
        lockfile: [2; 32],
        kind: Kind::Dependencies,
    }
}
fn material() -> Material {
    Material {
        size: 4,
        sha256: Sha256::digest(b"deps").into(),
    }
}
#[test]
fn shares_only_compatible_verified_material() {
    let root = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let cache = Cache::open(root.path()).unwrap();
    let mut key = key();
    let material = material();
    for (lockfile, project, hit) in [
        ([2; 32], "project-a", false),
        ([2; 32], "project-a", true),
        ([3; 32], "project-a", false),
        ([2; 32], "project-b", false),
    ] {
        key.lockfile = lockfile;
        key.project = project;
        let mut prepared = cache
            .prepare(&key, &material, |out| {
                assert!(!hit);
                out.write_all(b"deps")
            })
            .unwrap();
        assert_eq!(prepared.hit, hit);
        let mut bytes = Vec::new();
        prepared.file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"deps");
    }
}
#[test]
fn failures_and_poison_are_never_reused() {
    let root = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let cache = Cache::open(root.path()).unwrap();
    let key = key();
    let material = material();
    assert!(
        cache
            .prepare(&key, &material, |out| {
                out.write_all(b"de")?;
                Err(io::ErrorKind::UnexpectedEof.into())
            })
            .is_err()
    );
    assert!(
        cache
            .prepare(&key, &material, |out| out.write_all(b"oops"))
            .is_err()
    );
    assert!(
        !cache
            .prepare(&key, &material, |out| out.write_all(b"deps"))
            .unwrap()
            .hit
    );
    let path = std::fs::read_dir(root.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "cache"))
        .unwrap();
    std::fs::write(path, b"oops").unwrap();
    assert!(
        cache
            .prepare(&key, &material, |_| panic!("poison must be rejected"))
            .is_err()
    );
}

#[test]
fn concurrent_preparations_publish_once() {
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    let root = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let barrier = Barrier::new(8);
    let fills = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let cache = Cache::open(root.path()).unwrap();
                barrier.wait();
                cache
                    .prepare(&key(), &material(), |out| {
                        fills.fetch_add(1, Ordering::Relaxed);
                        out.write_all(b"deps")
                    })
                    .unwrap();
            });
        }
    });
    assert_eq!(fills.load(Ordering::Relaxed), 1);
}

#[test]
fn compatible_preparation_skips_a_dependency_download() {
    use std::{
        io::{BufRead, BufReader, Write},
        net::{TcpListener, TcpStream},
        time::{Duration, Instant},
    };

    let root = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir()
        .unwrap();
    let cache = Cache::open(root.path()).unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let body = vec![b'd'; 1024 * 1024];
    let reviewed = Material {
        size: body.len() as u64,
        sha256: Sha256::digest(&body).into(),
    };
    let serving = std::thread::spawn(move || {
        for stream in server.incoming().take(2) {
            let mut stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = String::new();
            BufReader::new(&stream).read_line(&mut request).unwrap();
            assert_eq!(request, "GET /dependency HTTP/1.0\r\n");
            write!(
                stream,
                "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    let mut key = key();
    for (lockfile, hit) in [([2; 32], false), ([2; 32], true), ([3; 32], false)] {
        key.lockfile = lockfile;
        let start = Instant::now();
        let result = cache
            .prepare(&key, &reviewed, |out| {
                assert!(!hit);
                let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5))?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.write_all(b"GET /dependency HTTP/1.0\r\n\r\n")?;
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line)?;
                assert_eq!(line, "HTTP/1.0 200 OK\r\n");
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line)?, 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                io::copy(&mut reader, out)?;
                Ok(())
            })
            .unwrap();
        assert_eq!(result.hit, hit);
        println!("1 MiB dependency, hit={hit}, {:?}", start.elapsed());
    }
    serving.join().unwrap();
}

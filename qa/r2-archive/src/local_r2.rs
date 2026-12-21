use std::{
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::fixture::Error;

pub struct LocalR2 {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl LocalR2 {
    pub fn open(directory: &Path) -> Result<Self, Error> {
        let module = std::env::var_os("TIX_ARCHIVE_MINIFLARE").ok_or(Error::Invalid)?;
        let module = PathBuf::from(module).canonicalize()?;
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("local-r2.mjs");
        std::fs::create_dir_all(directory)?;
        let mut child = Command::new("node")
            .current_dir(directory)
            .arg(script)
            .arg(module)
            .arg(directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = child.stdin.take().expect("piped input");
        let output = BufReader::new(child.stdout.take().expect("piped output"));
        let mut adapter = Self {
            child,
            input: Some(input),
            output,
        };
        adapter.request::<()>(json!({"op": "ready"}))?;
        Ok(adapter)
    }

    fn request<T: DeserializeOwned>(&mut self, request: Value) -> Result<T, Error> {
        let input = self.input.as_mut().ok_or(Error::Storage)?;
        serde_json::to_writer(&mut *input, &request).map_err(|_| Error::Storage)?;
        input.write_all(b"\n")?;
        input.flush()?;
        let mut response = String::new();
        self.output.read_line(&mut response)?;
        let reply: Value = serde_json::from_str(&response).map_err(|_| Error::Storage)?;
        serde_json::from_value(reply.get("ok").ok_or(Error::Storage)?.clone())
            .map_err(|_| Error::Storage)
    }

    pub fn get(&mut self, key: &str) -> Result<Vec<u8>, Error> {
        self.request(json!({"op": "get", "key": key}))
    }

    pub fn put_if_absent(&mut self, key: &str, envelope: &[u8]) -> Result<(), Error> {
        self.request(json!({"op": "put", "key": key, "envelope": envelope}))
    }
}

impl Drop for LocalR2 {
    fn drop(&mut self) {
        // EOF lets Miniflare dispose its workerd child before the fixture
        // removes the private bucket storage.
        self.input.take();
        let _ = self.child.wait();
    }
}

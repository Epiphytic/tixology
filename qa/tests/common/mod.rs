use serde_json::{Value, json};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub struct Project(pub String);

pub fn nonce() -> String {
    format!(
        "{}-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

pub fn key(n: u8) -> String {
    format!("{n:064x}")
}

pub fn pubkey(n: u8) -> String {
    tixology_identity::public_key(&key(n)).unwrap()
}

impl Project {
    pub fn new() -> Self {
        let host = std::env::var("TIXOLOGY_TEST_URL")
            .expect("set TIXOLOGY_TEST_URL to a disposable server");
        Self(format!("{host}/projects/test-{}", nonce()))
    }

    pub fn bootstrap(&self) {
        self.check(
            1,
            "POST",
            "/bootstrap",
            Some(json!({"recipient": pubkey(1)})),
            201,
        );
    }

    pub fn signed(&self, key_id: u8, method: &str, path: &str, body: &[u8]) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        tixology_identity::sign(
            &key(key_id),
            &format!("{}{path}", self.0),
            method,
            body,
            now,
            &nonce(),
        )
        .unwrap()
    }

    pub fn send(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        header: Option<&str>,
    ) -> (u16, String) {
        let (status, _, body) = self.send_with_content_type(method, path, body, header);
        (status, body)
    }

    pub fn send_with_content_type(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        header: Option<&str>,
    ) -> (u16, String, String) {
        self.send_headers(method, path, body, header, None)
    }

    pub fn send_headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        header: Option<&str>,
        proof: Option<&str>,
    ) -> (u16, String, String) {
        self.send_credentials(method, path, body, header.as_slice(), proof.as_slice())
    }

    pub fn send_credentials(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        authorization: &[&str],
        proofs: &[&str],
    ) -> (u16, String, String) {
        self.send_selected(method, path, body, authorization, proofs, None)
    }

    pub fn send_selected(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        authorization: &[&str],
        proofs: &[&str],
        profile: Option<&str>,
    ) -> (u16, String, String) {
        let mut cmd = Command::new("curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--max-time",
            "10",
            "--write-out",
            "\n%{http_code} %{content_type}",
            "--request",
            method,
        ]);
        if let Some(profile) = profile {
            cmd.args(["--header", &format!("Tixology-Auth-Profile: {profile}")]);
        }
        for header in authorization {
            cmd.args(["--header", &format!("Authorization: {header}")]);
        }
        for proof in proofs {
            cmd.args(["--header", &format!("DPoP: {proof}")]);
        }
        if !body.is_empty() {
            cmd.args([
                "--header",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
            ]);
        }
        let mut process = cmd
            .arg(format!("{}{path}", self.0))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        if !body.is_empty() {
            use std::io::Write;
            process.stdin.take().unwrap().write_all(body).unwrap();
        }
        let resp = process.wait_with_output().unwrap();
        assert!(
            resp.status.success(),
            "{}",
            String::from_utf8_lossy(&resp.stderr)
        );
        let stdout = String::from_utf8(resp.stdout).unwrap();
        let (body, metadata) = stdout.rsplit_once('\n').unwrap();
        let (status, mime) = metadata.split_once(' ').unwrap();
        (status.parse().unwrap(), mime.to_owned(), body.to_owned())
    }

    pub fn check(
        &self,
        key: u8,
        method: &str,
        path: &str,
        body: Option<Value>,
        status: u16,
    ) -> Value {
        let body = body.map(|value| value.to_string()).unwrap_or_default();
        let auth = self.signed(key, method, path, body.as_bytes());
        let (actual, result) = self.send(method, path, body.as_bytes(), Some(&auth));
        assert_eq!(
            actual, status,
            "{method} {path} returned {actual}: {result}"
        );
        serde_json::from_str(&result).unwrap_or(Value::Null)
    }
}

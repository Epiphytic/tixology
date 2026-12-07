//! Exercise the viewer with a disposable native server and fixture bearer credentials.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const PROJECT: &str = "dashboard-fixture";
const ISSUER: &str = "https://dashboard.example.invalid";
const AUDIENCE: &str = "dashboard";
const SUBJECT: &str = "viewer";
pub(super) const COMMENT: &str = "<img src=x> accepted fixture";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) struct Fixture {
    _server: Process,
    _directory: tempfile::TempDir,
    pub(super) origin: String,
    operator: Credentials,
    pub(super) viewer: Credentials,
}

impl Fixture {
    pub(super) fn new(extra_tasks: usize, comments: usize) -> Self {
        let operator = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
        let operator_key = operator.public_key().unwrap();
        let mut secret = [0u8; 32];
        secret[31] = 2;
        let key = SigningKey::from_slice(&secret).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let directory = tempfile::tempdir().unwrap();
        let executable = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../native/target/debug/tixology-native");
        let mut server = Process(
            Command::new(executable)
                .args(["--port", "0", "--db-dir"])
                .arg(directory.path())
                .env_clear()
                .env("TIXOLOGY_OPERATOR", &operator_key)
                .env(
                    "TIXOLOGY_JWT_CONFIG",
                    json!({
                        "issuer":ISSUER,"audience":AUDIENCE,
                        "jwks":{"keys":[{
                            "kid":"fixture","crv":"P-256","kty":"EC",
                            "x":B64.encode(point.x().unwrap()),"y":B64.encode(point.y().unwrap())
                        }]}
                    })
                    .to_string(),
                )
                .stdout(Stdio::piped())
                .spawn()
                .expect("build the native fixture server first"),
        );
        let mut address = String::new();
        BufReader::new(server.0.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        assert!(address.starts_with("127.0.0.1:"));
        let now = epoch();
        let header = json!({"typ":"at+jwt","alg":"ES256","kid":"fixture"});
        let claims = json!({"iss":ISSUER,"aud":AUDIENCE,"sub":SUBJECT,"iat":now,"exp":now+180});
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let signature: Signature = key.sign(input.as_bytes());
        let viewer = Credentials::Jwt {
            token: Zeroizing::new(format!("{input}.{}", B64.encode(signature.to_bytes()))),
            dpop_secret: None,
        };
        let fixture = Self {
            _server: server,
            _directory: directory,
            origin: format!("http://{}", address.trim()),
            operator,
            viewer,
        };
        fixture.admin("/bootstrap", json!({"recipient":operator_key}), 201);
        for (id, path) in [
            ("phase", "/task/phase/"),
            ("inside", "/task/phase/inside/"),
            ("before", "/task/phase/before/"),
            ("hidden", "/task/hidden/"),
        ] {
            fixture.admin("/nodes", json!({"id":id,"path":path,"title":id}), 201);
        }
        for index in 0..extra_tasks {
            let id = format!("sample-{index:03}");
            fixture.admin(
                "/nodes",
                json!({"id":id,"path":format!("/task/phase/{id}/"),"title":id}),
                201,
            );
        }
        for prerequisite in ["before", "hidden"] {
            fixture.admin(
                "/edges",
                json!({"from_id":"inside","to_id":prerequisite,"kind":"depends_on"}),
                201,
            );
        }
        fixture.admin(
            "/grants",
            json!({
                "id":"viewer","parent_id":"root-task","branch":"/task/phase/","actions":["read"],
                "recipient":tixology_identity::jwt_principal(ISSUER,SUBJECT,PROJECT)
            }),
            201,
        );
        fixture.admin(
            "/tasks/hidden/comment",
            json!({"comment":"hidden comment fixture"}),
            200,
        );
        for index in 0..comments {
            fixture.admin(
                "/tasks/inside/comment",
                json!({"comment":format!("Comment fixture {index:03}")}),
                200,
            );
        }
        fixture.admin("/tasks/inside/comment", json!({"comment":COMMENT}), 200);
        fixture.runs();
        fixture
    }

    fn runs(&self) {
        let task = "before";
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        for index in 0..2 {
            let operation = if index == 0 { "claim" } else { "force" };
            let lease = self.admin(
                &format!("/tasks/{task}/{operation}"),
                json!({"lease_seconds":150}),
                200,
            );
            let generation = lease["generation"].as_str().unwrap();
            let run = format!("{ms:012x}7000800000000000000{index}");
            let tree = format!("{index:032x}");
            self.admin(
                &format!("/tasks/{task}/actions/runs"),
                json!({
                    "project":PROJECT,"task":task,"generation":generation,
                    "run_id":run,"worktree_id":tree,"host":"codex"
                }),
                200,
            );
            self.admin(&format!("/tasks/{task}/actions"),json!({
                "run_id":run,"events":[
                    {"event_id":format!("{index:032x}"),"type":"run_start","version":1,"observed_at":epoch(),"payload":{}},
                    {"event_id":format!("{:032x}",index+2),"type":"file_batch","version":1,"observed_at":epoch(),"payload":{"changes":[{"operation":"modify","path":format!("src/file-{index}.rs")}]}}
                ]
            }),200);
        }
    }

    fn admin(&self, route: &str, body: Value, status: u16) -> Value {
        self.request(Request::post(route, body), &self.operator, status)
    }

    fn request(&self, request: Request, credentials: &Credentials, status: u16) -> Value {
        let url = request.url(&self.origin, PROJECT).unwrap();
        let mut response = match super::super::http_exchange(
            &request,
            &url,
            credentials,
            Some(Instant::now() + READ_LIMIT),
            false,
        ) {
            Ok(response) => response,
            Err(_) => panic!("fixture request failed"),
        };
        assert_eq!(
            response.status().as_u16(),
            status,
            "fixture route {}",
            request.route
        );
        serde_json::from_slice(&response.body_mut().read_to_vec().unwrap()).unwrap()
    }

    pub(super) fn projection(&self) -> Projection {
        Projection::new(PROJECT, "phase")
    }

    pub(super) fn read(&self, request: Request) -> std::result::Result<Value, u16> {
        signed_read(request, &self.origin, PROJECT, &self.viewer)
    }
}

fn epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
#[ignore = "requires the disposable native binary: cargo build --locked --manifest-path crates/native/Cargo.toml"]
fn dashboard_native_reader_cannot_infer_a_hidden_sibling_and_loses_revoked_evidence() {
    let fixture = Fixture::new(0, 21);
    let mut viewer = fixture.projection();
    let read = |request| fixture.read(request);
    let phase = viewer.view("phase", read).unwrap();
    assert_eq!(phase["counts"]["total"], 3);
    assert_eq!(
        phase["dependencies"],
        json!([{"task":"inside","prerequisite":"before","unmet":true}])
    );
    assert!(!phase.to_string().contains("hidden"));
    assert_eq!(viewer.view("task/hidden", read), Err(404));
    assert_eq!(
        viewer.view("task/inside", read).unwrap()["latest_comment"]["text"],
        COMMENT
    );
    let historic = viewer.view("task/before", read).unwrap();
    assert_eq!(historic["runs"].as_array().unwrap().len(), 2);
    assert_eq!(historic["actions"].as_array().unwrap().len(), 4);
    assert!(historic["claim"]["expires_at"].as_i64().is_some());
    assert_eq!(historic["runs"][0]["current_claim"], false);
    assert_eq!(historic["runs"][1]["current_claim"], true);
    assert_eq!(
        historic["claim"]["generation"],
        historic["runs"][1]["generation"]
    );
    fixture.request(
        Request::post("/tasks/inside/comment", json!({"comment":"must fail"})),
        &fixture.viewer,
        401,
    );
    fixture.admin("/tasks/before/actions/purge", json!({}), 200);
    let purged = viewer.view("task/before", read).unwrap();
    assert!(purged["actions"].as_array().unwrap().is_empty());
    fixture.admin("/grants/viewer/revoke", json!({}), 200);
    assert_eq!(viewer.view("task/before", read), Err(404));
    assert_eq!(viewer.view("phase", read), Err(404));
}

#[test]
#[ignore = "requires the disposable native binary"]
fn dashboard_native_watch_invalidates_visible_phase_status() {
    let fixture = Fixture::new(0, 0);
    let mut watch = super::invalidation::Invalidation::default();
    watch.select("/task/phase/", true);
    assert_eq!(
        watch.poll(&fixture.origin, PROJECT, &fixture.viewer),
        (true, true)
    );
    assert_eq!(
        watch.poll(&fixture.origin, PROJECT, &fixture.viewer),
        (false, true)
    );
    fixture.admin(
        "/nodes",
        json!({"id":"later","path":"/task/phase/later/","title":"later"}),
        201,
    );
    let deadline = Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let (changed, live) = watch.poll(&fixture.origin, PROJECT, &fixture.viewer);
        assert!(live);
        if changed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "visible branch change did not invalidate the dashboard"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires Node 22+, Chrome, and the disposable native binary"]
fn dashboard_browser_fixture() {
    let Fixture {
        _server,
        _directory,
        origin,
        viewer,
        ..
    } = Fixture::new(48, 100);
    let (listener, session, launch_url) = bind().unwrap();
    std::thread::spawn(move || {
        let mut view = View::new(&origin, PROJECT, "phase", None);
        let _ = serve(listener, session, |path| view.reply(path, Some(&viewer)));
    });
    let driver = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../qa/dashboard_browser.mjs");
    let mut node = Command::new("node")
        .arg(driver)
        .env_clear()
        .envs(
            ["PATH", "HOME", "TMPDIR", "A5_CHROME", "A5_SCREENSHOT"]
                .into_iter()
                .filter_map(|name| env::var_os(name).map(|value| (name, value))),
        )
        .stdin(Stdio::piped())
        .spawn()
        .expect("start the browser fixture driver");
    node.stdin
        .take()
        .unwrap()
        .write_all(launch_url.as_bytes())
        .unwrap();
    assert!(node.wait().unwrap().success());
}

#[test]
#[ignore = "requires the disposable native binary"]
fn dashboard_native_profile() {
    for total in [51, 131] {
        let fixture = Fixture::new(total - 3, 100);
        for target in ["phase", "task/inside", "task/before"] {
            let mut samples = Vec::new();
            for _ in 0..7 {
                let mut viewer = fixture.projection();
                let start = Instant::now();
                let mut output = viewer
                    .view(target, |request| fixture.read(request))
                    .unwrap();
                for _ in 0..7 {
                    if output["catching_up"] != true {
                        break;
                    }
                    output = viewer
                        .view(target, |request| fixture.read(request))
                        .unwrap();
                }
                assert_ne!(output["catching_up"], true);
                samples.push(start.elapsed().as_secs_f64() * 1000.0);
                if target == "phase" {
                    assert_eq!(output["counts"]["total"], total.min(128));
                    assert_eq!(output["limited"], total > 128);
                } else if target == "task/inside" {
                    assert_eq!(output["latest_comment"]["text"], COMMENT);
                } else {
                    assert_eq!(output["runs"].as_array().unwrap().len(), 2);
                }
            }
            let first = samples.remove(0);
            samples.sort_by(f64::total_cmp);
            eprintln!(
                "dashboard SQLite fixture: {total} readable tix, 101 comments, 2 runs, 4 actions; {target}; first {first:.1} ms, six samples median {:.1} ms, max {:.1} ms",
                (samples[2] + samples[3]) / 2.0,
                samples[5]
            );
        }
    }
}

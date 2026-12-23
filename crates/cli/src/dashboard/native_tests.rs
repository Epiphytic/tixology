//! Exercise the viewer with a disposable native server and fixture bearer credentials.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const PROJECT: &str = "dashboard-fixture";
const ISSUER: &str = "https://dashboard.example.invalid";
const AUDIENCE: &str = "dashboard";
const SUBJECT: &str = "viewer";
pub(super) const COMMENT: &str = "<img src=x> accepted fixture";
const COMPLETED: u64 = 1_700_000_000_123;
const COMMAND: &str = "printf '<img src=x>' [REDACTED]";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) struct Fixture {
    server: Option<(Process, tempfile::TempDir)>,
    pub(super) origin: String,
    operator: Credentials,
    pub(super) viewer: Credentials,
}

impl Fixture {
    pub(super) fn new(extra_tasks: usize, comments: usize) -> Self {
        Self::with_server(extra_tasks, comments, true, None)
    }

    fn with_server(
        extra_tasks: usize,
        comments: usize,
        dependencies: bool,
        executable: Option<&Path>,
    ) -> Self {
        let operator = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
        let operator_key = operator.public_key().unwrap();
        let mut secret = [0u8; 32];
        secret[31] = 2;
        let key = SigningKey::from_slice(&secret).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let directory = tempfile::tempdir().unwrap();
        let executable = executable
            .map(Path::to_path_buf)
            .or_else(|| env::var_os("TIXOLOGY_DASHBOARD_FIXTURE_NATIVE").map(PathBuf::from))
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../native/target/debug/tixology-native")
            });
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
            server: Some((server, directory)),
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
        if dependencies {
            for prerequisite in ["before", "hidden"] {
                fixture.admin(
                    "/edges",
                    json!({"from_id":"inside","to_id":prerequisite,"kind":"depends_on"}),
                    201,
                );
            }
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

    fn database(&self) -> PathBuf {
        let (_, directory) = self.server.as_ref().unwrap();
        std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "sqlite3"))
            .unwrap()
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

    fn command_run(&self, task: &str, suffix: usize) -> String {
        let lease = self.admin(
            &format!("/tasks/{task}/force"),
            json!({"lease_seconds":150}),
            200,
        );
        let run = format!("{:012x}70008000{suffix:012x}", epoch() * 1000);
        self.admin(
            &format!("/tasks/{task}/actions/runs"),
            json!({
                "project":PROJECT,"task":task,"generation":lease["generation"],
                "run_id":run,"worktree_id":format!("{suffix:032x}"),"host":"codex"
            }),
            200,
        );
        run
    }

    fn commands(&self) -> (String, u64) {
        self.admin(
            "/nodes",
            json!({"id":"history","path":"/task/phase/history/","title":"history"}),
            201,
        );
        let run = self.command_run("history", 2);
        let hidden = self.command_run("hidden", 3);
        let now = COMPLETED;
        self.admin(
            "/tasks/history/actions",
            json!({"run_id":run,"events":[{
                "event_id":"files","type":"file_batch","version":1,"observed_at":epoch(),
                "payload":{"changes":[{"operation":"modify","path":"src/history.rs"}]}
            }]}),
            200,
        );
        let mut events = vec![command_event(
            "failed",
            COMMAND,
            now,
            json!({"exit_code":7,"duration_ms":42}),
        )];
        // Equal timestamps span the page boundary. Insert the newest first so
        // receipt order alone cannot produce the expected history.
        for index in 0..21 {
            let command = if index == 20 {
                "x".repeat(1024)
            } else {
                format!("command {index:02}")
            };
            events.push(command_event(
                &format!("command-{index:02}"),
                &command,
                now - 1,
                if index == 0 {
                    json!({"signal":15})
                } else {
                    json!({"exit_code":0})
                },
            ));
        }
        self.append_commands("history", &run, &events);
        self.append_commands(
            "hidden",
            &hidden,
            &[command_event(
                "hidden",
                "hidden command fixture",
                now,
                json!({"exit_code":0}),
            )],
        );
        (run, now)
    }

    fn append_commands(&self, task: &str, run: &str, events: &[Value]) {
        self.admin(
            &format!("/tasks/{task}/actions"),
            json!({"run_id":run,"events":events}),
            200,
        );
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

fn update_fixture_db(database: &Path, sql: &str) {
    let updated = Command::new("sqlite3")
        .arg(database)
        .arg(".timeout 3000")
        .arg(format!("{sql}; SELECT changes();"))
        .output()
        .unwrap();
    assert!(
        updated.status.success(),
        "{}",
        String::from_utf8_lossy(&updated.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&updated.stdout).trim(), "1");
}

fn command_event(id: &str, command: &str, completed: u64, outcome: Value) -> Value {
    let mut payload = outcome.as_object().unwrap().clone();
    payload.insert("command".into(), json!(command));
    payload.insert("completed_at_ms".into(), json!(completed));
    json!({"event_id":id,"observed_at":epoch(),"type":"command_execution","version":1,"payload":payload})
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
#[ignore = "requires the disposable native binary"]
fn dashboard_command_history_reads_scoped_pages_in_completion_order() {
    let fixture = Fixture::new(0, 0);
    let (_, completed) = fixture.commands();
    let mut viewer = fixture.projection();
    let read = |request| fixture.read(request);
    let mut phase_reads = Vec::new();
    let phase = viewer
        .view("phase", |request| {
            phase_reads.push(request.route.clone());
            read(request)
        })
        .unwrap();
    assert_eq!(
        phase_reads,
        [
            "/nodes/phase",
            "/exports/jsonld",
            "/tasks/phase/status?include=latest-command",
            "/tasks/before/status?include=latest-command",
            "/tasks/history/status?include=latest-command",
            "/tasks/inside/status?include=latest-command",
            "/nodes/phase",
        ]
    );
    let summary = phase["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "history")
        .unwrap();
    assert_eq!(summary["latest_command"]["command"], COMMAND);
    assert!(!phase.to_string().contains("hidden command fixture"));

    let mut page_requests = Vec::new();
    let first = viewer
        .view("task/history", |request| {
            if request.route.contains("command-executions") {
                page_requests.push(request.route.clone());
            }
            read(request)
        })
        .unwrap();
    let entries = first["command_history"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 20);
    assert_eq!(
        entries[0],
        json!({"command":COMMAND,"exit_code":7,"completed_at_ms":completed,"duration_ms":42})
    );
    assert_eq!(entries[1]["command"], "x".repeat(1024));
    assert_eq!(entries[19]["command"], "command 02");
    let cursor = first["command_history"]["next_cursor"].as_str().unwrap();
    let last = viewer
        .view(&format!("task/history/{cursor}"), |request| {
            if request.route.contains("command-executions") {
                page_requests.push(request.route.clone());
            }
            read(request)
        })
        .unwrap();
    assert_eq!(
        page_requests,
        [
            "/tasks/history/command-executions?limit=20".to_owned(),
            format!("/tasks/history/command-executions?after={cursor}&limit=20"),
        ]
    );
    assert_eq!(
        last["command_history"]["entries"],
        json!([
            {"command":"command 01","exit_code":0,"completed_at_ms":completed-1},
            {"command":"command 00","signal":15,"completed_at_ms":completed-1}
        ])
    );
    assert!(last["command_history"]["next_cursor"].is_null());
    assert_eq!(
        viewer.view(&format!("task/hidden/{cursor}"), read),
        Err(404)
    );
    let sibling = viewer.view(&format!("task/before/{cursor}"), read).unwrap();
    assert_eq!(sibling["command_history"]["state"], "expired");
    assert!(!sibling.to_string().contains(COMMAND));

    let actions = read(Request::new(Method::GET, "/tasks/history/actions", None)).unwrap();
    let file_cursor = actions["actions"][0]["cursor"].as_str().unwrap();
    assert_eq!(actions["actions"][0]["type"], "file_batch");
    assert_eq!(
        viewer
            .view(&format!("task/history/{file_cursor}"), read)
            .unwrap()["command_history"],
        json!({"state":"expired"})
    );

    let empty = viewer.view("task/before", read).unwrap();
    assert_eq!(empty["command_history"]["state"], "ready");
    assert_eq!(empty["command_history"]["entries"], json!([]));
    let failed = viewer
        .view("task/before", |request| {
            if request
                .route
                .starts_with("/tasks/before/command-executions")
            {
                return Err(503);
            }
            fixture.read(request)
        })
        .unwrap();
    assert_eq!(failed["command_history"]["state"], "unavailable");
    assert!(failed["command_history"]["entries"].is_null());

    fixture.admin("/tasks/history/actions/purge", json!({}), 200);
    assert_eq!(
        viewer
            .view(&format!("task/history/{cursor}"), read)
            .unwrap()["command_history"],
        json!({"state":"expired"})
    );
}

#[test]
#[ignore = "requires the disposable native binary and sqlite3"]
fn dashboard_command_summary_excludes_legacy_future_completion() {
    let fixture = Fixture::new(0, 0);
    fixture.commands();
    // Model a stored row from a server before the append-time clock check.
    update_fixture_db(
        &fixture.database(),
        "UPDATE task_actions SET payload = json_set(payload, '$.completed_at_ms', 9007199254740991, '$.stdout', 'private legacy output') WHERE task_id = 'history' AND event_id = 'command-19'",
    );
    let mut viewer = fixture.projection();
    let phase = viewer
        .view("phase", |request| fixture.read(request))
        .unwrap();
    let history = phase["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "history")
        .unwrap();
    assert_eq!(history["latest_command"]["command"], COMMAND);
    let detail = viewer
        .view("task/history", |request| fixture.read(request))
        .unwrap();
    assert_eq!(
        detail["command_history"]["entries"][0],
        json!({"command":"command 19","completed_at_ms":9_007_199_254_740_991u64,"exit_code":0})
    );
    assert!(!detail.to_string().contains("private legacy output"));
}

#[test]
#[ignore = "requires the disposable native binary"]
fn dashboard_command_rows_do_not_replace_timeline_evidence() {
    let fixture = Fixture::new(0, 0);
    let (run, _) = fixture.commands();
    for batch in 0..4 {
        let events = (0..32)
            .map(|index| {
                command_event(
                    &format!("batch-{batch}-{index}"),
                    "fixture command",
                    COMPLETED,
                    json!({"exit_code":0}),
                )
            })
            .collect::<Vec<_>>();
        fixture.append_commands("history", &run, &events);
    }
    let mut viewer = fixture.projection();
    for _ in 0..2 {
        let detail = viewer
            .view("task/history", |request| fixture.read(request))
            .unwrap();
        let actions = detail["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["type"], "file_batch");
        assert_eq!(detail["runs"][0]["paths"], json!(["src/history.rs"]));
        assert_eq!(detail["recent_only"], false);
        assert_eq!(detail["catching_up"], false);
    }
}

#[test]
#[ignore = "requires the disposable native binary"]
fn dashboard_command_only_run_keeps_accepted_run_attribution() {
    let fixture = Fixture::new(0, 0);
    let run = fixture.command_run("phase", 4);
    fixture.append_commands(
        "phase",
        &run,
        &[command_event(
            "command-only",
            "fixture command",
            COMPLETED,
            json!({"exit_code":0}),
        )],
    );
    let mut viewer = fixture.projection();
    let detail = viewer
        .view("task/phase", |request| fixture.read(request))
        .unwrap();
    assert_eq!(detail["actions"], json!([]));
    assert_eq!(detail["instrumentation"], "reported");
    assert!(detail["last_activity"].is_i64());
    assert_eq!(detail["runs"][0]["run_id"], run);
    assert_eq!(detail["runs"][0]["current_claim"], true);
    fixture.admin("/tasks/phase/actions/purge", json!({}), 200);
    let purged = viewer
        .view("agents/phase", |request| fixture.read(request))
        .unwrap();
    assert_eq!(purged["runs"], json!([]));
    assert!(purged["last_activity"].is_null());
}

#[test]
#[ignore = "requires the disposable native binary"]
fn dashboard_command_routes_can_be_absent_on_an_older_server() {
    let fixture = Fixture::new(0, 0);
    fixture.commands();
    let mut viewer = fixture.projection();
    let read = |request: Request| {
        if let Some(ordinary) = request
            .route
            .strip_suffix(tixology::TASK_STATUS_LATEST_COMMAND_QUERY)
        {
            return fixture.read(Request::new(Method::GET, ordinary, None));
        }
        if request.route.contains("/command-executions") {
            return Err(404);
        }
        fixture.read(request)
    };
    let phase = viewer.view("phase", read).unwrap();
    assert_eq!(phase["counts"]["total"], 4);
    assert!(phase["nodes"].as_array().unwrap().iter()
        .all(|row| row["latest_command_unavailable"] == true && row["latest_command"].is_null()));
    let detail = viewer.view("task/inside", read).unwrap();
    assert_eq!(detail["command_history"], json!({"state":"unavailable"}));
    assert_eq!(detail["latest_comment"]["text"], COMMENT);
}

#[test]
#[ignore = "requires the disposable native binary and sqlite3"]
fn dashboard_command_reads_recheck_access_after_not_found() {
    let legacy_binary = env::var_os("TIXOLOGY_DASHBOARD_FIXTURE_LEGACY").map(PathBuf::from);
    for (target, legacy) in [("phase", false), ("phase", true), ("task/history", false)] {
        let executable = legacy.then_some(legacy_binary.as_deref()).flatten();
        let fixture = Fixture::with_server(0, 0, true, executable);
        fixture.commands();
        let mut viewer = fixture.projection();
        let mut revoked = false;
        let result = viewer.view(target, |mut request| {
            let command_read = if target == "phase" && !legacy {
                request.route == "/tasks/history/status?include=latest-command"
            } else {
                request
                    .route
                    .starts_with("/tasks/history/command-executions")
            };
            if legacy
                && executable.is_none()
                && let Some(ordinary) = request
                    .route
                    .strip_suffix(tixology::TASK_STATUS_LATEST_COMMAND_QUERY)
            {
                request.route = ordinary.to_owned();
            }
            if !revoked && command_read {
                if target == "phase" {
                    // Move this tix outside the viewer's grant while the phase stays readable.
                    update_fixture_db(
                        &fixture.database(),
                        "UPDATE nodes SET path = '/task/hidden/history/' WHERE id = 'history'",
                    );
                } else {
                    fixture.admin("/grants/viewer/revoke", json!({}), 200);
                }
                revoked = true;
            }
            let result = fixture.read(request);
            if command_read {
                assert_eq!(result, Err(404));
            }
            result
        });
        assert!(revoked);
        if target == "phase" {
            let phase = result.unwrap();
            assert_eq!(phase["counts"]["total"], 3);
            assert!(!phase.to_string().contains("history"));
        } else {
            assert_eq!(result, Err(404));
        }
    }
}

#[test]
#[ignore = "requires the disposable native binary"]
fn dashboard_command_phase_discards_results_if_root_access_is_revoked() {
    let legacy = env::var_os("TIXOLOGY_DASHBOARD_FIXTURE_LEGACY").map(PathBuf::from);
    for executable in std::iter::once(None).chain(legacy.as_deref().map(Some)) {
        let fixture = Fixture::with_server(0, 0, true, executable);
        let mut root_reads = 0;
        let result = fixture.projection().view("phase", |request| {
            if request.route == "/nodes/phase" {
                root_reads += 1;
                if root_reads == 2 {
                    fixture.admin("/grants/viewer/revoke", json!({}), 200);
                }
            }
            fixture.read(request)
        });
        assert_eq!(root_reads, 2);
        assert_eq!(result, Err(404));
    }
}

#[test]
#[ignore = "requires the disposable native binary"]
fn dashboard_command_history_is_not_read_for_agent_runs() {
    let fixture = Fixture::new(0, 0);
    let result = fixture
        .projection()
        .view("agents/before", |request| {
            assert!(!request.route.contains("/command-executions"));
            fixture.read(request)
        })
        .unwrap();
    assert_eq!(result["runs"].as_array().unwrap().len(), 2);
}

#[test]
#[ignore = "requires Node 22+, Chrome, sqlite3, and the disposable native binary"]
fn dashboard_browser_fixture() {
    let mut fixture = Fixture::new(48, 100);
    let (run, completed) = fixture.commands();
    let database = fixture.database();
    let _server = fixture.server.take();
    let (listener, session, launch_url) = bind().unwrap();
    std::thread::spawn(move || {
        let mut view = View::new(&fixture.origin, PROJECT, "phase", None);
        let mut inserted = 0;
        let _ = serve(listener, session, |path, _| match path {
            "fixture/append" => {
                inserted += 1;
                fixture.append_commands(
                    "history",
                    &run,
                    &[command_event(
                        &format!("refresh-{inserted}"),
                        &format!("live command {inserted}"),
                        completed + inserted,
                        json!({"exit_code":0}),
                    )],
                );
                Reply::empty("204 No Content")
            }
            "fixture/fail-history" => {
                update_fixture_db(
                    &database,
                    "UPDATE task_actions SET payload = json_set(payload, '$.duration_ms', 'invalid') WHERE task_id = 'history' AND event_id = 'failed'",
                );
                Reply::empty("204 No Content")
            }
            "fixture/restore-history" => {
                update_fixture_db(
                    &database,
                    "UPDATE task_actions SET payload = json_set(payload, '$.duration_ms', 42) WHERE task_id = 'history' AND event_id = 'failed'",
                );
                Reply::empty("204 No Content")
            }
            "fixture/purge" => {
                fixture.admin("/tasks/history/actions/purge", json!({}), 200);
                Reply::empty("204 No Content")
            }
            _ => view.reply(path, Some(&fixture.viewer)),
        });
    });
    run_chrome(&launch_url);
}

#[test]
#[ignore = "requires the signed loopback command qualification fixture and Chrome"]
fn dashboard_browser_signed_commands() {
    let origin = env::var("TIX_QA_COMMAND_HISTORY_ORIGIN").unwrap();
    let url = url::Url::parse(&origin).unwrap();
    assert_eq!(url.scheme(), "http");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert!(url.port().is_some());
    let (listener, session, launch_url) = bind().unwrap();
    std::thread::spawn(move || {
        let viewer = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 3)));
        let mut view = View::new(&origin, "dashboard-command-fixture", "first", None);
        view.projection.pin_root("/task/visible/first/");
        serve(listener, session, |path, _| view.reply(path, Some(&viewer))).unwrap();
    });
    run_chrome(&json!({"launch": launch_url.as_str()}).to_string());
}

fn run_chrome(input: &str) {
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
        .write_all(input.as_bytes())
        .unwrap();
    assert!(node.wait().unwrap().success());
}

#[test]
#[ignore = "CLI process for the standalone loopback fixture"]
fn dashboard_standalone_fixture_cli() {
    use clap::Parser;

    let args = env::args().skip_while(|arg| arg != "--").skip(1);
    if env::var_os("TIX_TEST_WORKER_STORE").is_none() {
        return;
    }
    let options = Options::try_parse_from(std::iter::once("tix".into()).chain(args)).unwrap();
    let url = url::Url::parse(options.origin.as_deref().unwrap()).unwrap();
    assert_eq!(url.scheme(), "http");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert!(url.port().is_some());
    let code = match crate::run(options, false, false) {
        Ok(()) => 0,
        Err((code, error)) => {
            eprintln!("{error}");
            code
        }
    };
    std::process::exit(code.into());
}

fn dashboard_profile_fixture(total: usize, executable: Option<&Path>) -> Fixture {
    let fixture = Fixture::with_server(total - 3, 100, false, executable);
    let tasks = ["phase", "inside", "before"]
        .map(str::to_owned)
        .into_iter()
        .chain((0..total - 3).map(|index| format!("sample-{index:03}")));
    for (index, task) in tasks.enumerate() {
        let run = if task == "before" {
            let page = fixture
                .read(Request::new(Method::GET, "/tasks/before/actions", None))
                .unwrap();
            page["actions"].as_array().unwrap().last().unwrap()["binding"]["run_id"]
                .as_str()
                .unwrap()
                .to_owned()
        } else {
            fixture.command_run(&task, index + 10)
        };
        fixture.append_commands(
            &task,
            &run,
            &[command_event(
                "profile",
                "profile command",
                COMPLETED,
                json!({"exit_code":0}),
            )],
        );
    }
    fixture
}

#[test]
#[ignore = "requires the disposable native binary; set TIXOLOGY_DASHBOARD_FIXTURE_LEGACY for a paired profile"]
fn dashboard_native_profile() {
    let legacy = env::var_os("TIXOLOGY_DASHBOARD_FIXTURE_LEGACY").map(PathBuf::from);
    for total in [51, 131] {
        let fixture = dashboard_profile_fixture(total, None);
        let legacy_fixture = legacy
            .as_deref()
            .map(|binary| dashboard_profile_fixture(total, Some(binary)));
        for target in ["phase", "task/inside", "task/before", "agents/before"] {
            let mut samples = Vec::new();
            let mut command_samples = Vec::new();
            let mut read_counts = Vec::new();
            let mut legacy_samples = Vec::new();
            for _ in 0..7 {
                let mut viewer = fixture.projection();
                let start = Instant::now();
                let mut command_reads = 0;
                let mut total_reads = 0;
                let mut command_elapsed = std::time::Duration::ZERO;
                let mut read = |request: Request| {
                    total_reads += 1;
                    if !request.route.contains("/command-executions") {
                        return fixture.read(request);
                    }
                    command_reads += 1;
                    let start = Instant::now();
                    let result = fixture.read(request);
                    command_elapsed += start.elapsed();
                    result
                };
                let mut output = viewer.view(target, &mut read).unwrap();
                for _ in 0..7 {
                    if output["catching_up"] != true {
                        break;
                    }
                    output = viewer.view(target, &mut read).unwrap();
                }
                assert_ne!(output["catching_up"], true);
                samples.push(start.elapsed().as_secs_f64() * 1000.0);
                command_samples.push(command_elapsed.as_secs_f64() * 1000.0);
                read_counts.push(total_reads);
                if target == "phase" {
                    assert_eq!(output["counts"]["total"], total.min(128));
                    assert_eq!(output["limited"], total > 128);
                    assert_eq!(command_reads, 0);
                    assert_eq!(total_reads, total.min(128) + 3);
                    assert!(
                        output["nodes"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|node| node["latest_command"]["command"] == "profile command")
                    );
                    if let Some(legacy) = &legacy_fixture {
                        let start = Instant::now();
                        let mut reads = 0;
                        let mut latest_reads = 0;
                        let previous = legacy
                            .projection()
                            .view("phase", |request| {
                                reads += 1;
                                latest_reads += usize::from(
                                    request.route.ends_with("/command-executions/latest"),
                                );
                                assert!(
                                    !request.route.ends_with("/status"),
                                    "unexpected bare status read: {}",
                                    request.route
                                );
                                legacy.read(request)
                            })
                            .unwrap();
                        let legacy_ms = start.elapsed().as_secs_f64() * 1000.0;
                        assert_eq!(previous, output);
                        assert_eq!(latest_reads, total.min(128));
                        assert_eq!(reads, 2 * total.min(128) + 3);
                        legacy_samples.push(legacy_ms);
                        eprintln!(
                            "dashboard SQLite fixture: {total} readable tix; phase pair {}; {reads} legacy signed reads {legacy_ms:.1} ms, {total_reads} enriched signed reads {:.1} ms",
                            samples.len(),
                            samples.last().unwrap(),
                        );
                    }
                } else if target == "task/inside" {
                    assert_eq!(output["latest_comment"]["text"], COMMENT);
                } else {
                    assert_eq!(output["runs"].as_array().unwrap().len(), 2);
                    assert_eq!(command_reads, usize::from(target == "task/before"));
                }
            }
            if !legacy_samples.is_empty() {
                let first = legacy_samples.remove(0);
                legacy_samples.sort_by(f64::total_cmp);
                eprintln!(
                    "dashboard SQLite fixture: {total} readable tix; legacy phase; {} signed reads per sample; first {first:.1} ms, six samples median {:.1} ms, max {:.1} ms",
                    2 * total.min(128) + 3,
                    (legacy_samples[2] + legacy_samples[3]) / 2.0,
                    legacy_samples[5],
                );
            }
            let first = samples.remove(0);
            command_samples.remove(0);
            samples.sort_by(f64::total_cmp);
            command_samples.sort_by(f64::total_cmp);
            eprintln!(
                "dashboard SQLite fixture: {total} readable tix, 101 comments, {total} task commands, 2 runs on before; {target}; {read_counts:?} signed reads; first {first:.1} ms, six samples median {:.1} ms, max {:.1} ms; separate command reads median {:.1} ms, max {:.1} ms",
                (samples[2] + samples[3]) / 2.0,
                samples[5],
                (command_samples[2] + command_samples[3]) / 2.0,
                command_samples[5],
            );
        }
    }
}

mod managed;

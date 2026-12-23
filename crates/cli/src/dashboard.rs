mod ci;
mod http;
mod invalidation;
mod local;
mod managed_graph;
#[cfg(test)]
mod native_tests;

use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    time::Instant,
};

use super::{
    Credentials, Method, Options, Request, agent, canonical_origin, env, failure, federation,
    input_error, lifecycle, oidc, scope_config, session, validate_id,
};
use clap::Args as ClapArgs;
use zeroize::Zeroizing;

use self::{
    http::{Reply, Session},
    invalidation::Invalidation,
    projection::Projection,
};

type Result<T> = std::result::Result<T, super::CliError>;
const IO_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(ClapArgs)]
pub(super) struct Args {
    /// ID of a readable phase or task subtree
    root: String,
    /// Dedicated OIDC bearer profile with a task-subtree read grant
    #[arg(long, required_unless_present_any = ["viewer_identity", "local_ci_profile"])]
    viewer_profile: Option<String>,
    /// Public identity file from a nondelegable task-read subagent provision
    #[arg(long, conflicts_with = "viewer_profile")]
    viewer_identity: Option<std::path::PathBuf>,
    /// Absolute path to activity.py from a trusted agent-turn plugin
    #[arg(long)]
    activity_reader: Option<std::path::PathBuf>,
    /// Allow ticket CI mutations with the configured viewer profile
    #[arg(long, conflicts_with = "viewer_identity")]
    ci_actions: bool,
    /// Use this Nostr profile as the sole dashboard identity for a local CI session
    #[arg(long, requires = "ci_actions", conflicts_with_all = ["viewer_identity", "viewer_profile"])]
    local_ci_profile: Option<String>,
}

pub(super) fn run(args: &Args, options: &Options) -> Result<()> {
    if session::active() {
        return Err(input_error(
            "start the dashboard outside the agent signing session",
        ));
    }
    if options.site.is_some() || options.identity_file.is_some() || options.profile.is_some() {
        return Err(input_error(
            "select the dashboard signer with --viewer-identity or --viewer-profile",
        ));
    }
    validate_id(&args.root).map_err(input_error)?;
    let checkout = scope_config::Checkout::discover(&env::current_dir().map_err(failure)?)?;
    let binding = checkout
        .as_ref()
        .map(scope_config::Checkout::trace_binding)
        .transpose()?
        .flatten();
    let local = args
        .activity_reader
        .as_deref()
        .map(|script| {
            let checkout = checkout
                .as_ref()
                .ok_or_else(|| input_error("start in the activity reader's Git repository"))?;
            local::LocalReader::new(checkout.worktree_root(), script)
        })
        .transpose()?;
    let viewer = if let Some(profile) = &args.local_ci_profile {
        let origin = options
            .origin
            .clone()
            .ok_or_else(|| input_error("local CI mode requires --origin"))?;
        let project = options
            .project
            .clone()
            .ok_or_else(|| input_error("local CI mode requires --project"))?;
        Viewer::LocalCi {
            profile: profile.clone(),
            origin,
            project,
        }
    } else {
        Viewer::select(args, binding.as_ref())?
    };
    let origin = options.origin.as_deref().unwrap_or(viewer.target().0);
    let project = options
        .project
        .as_deref()
        .or_else(|| viewer.target().1)
        .or_else(|| binding.as_ref().map(|binding| binding.project.as_str()))
        .ok_or_else(|| input_error("the dashboard requires --project or an enrolled checkout"))?;
    let (origin, _) = canonical_origin(origin).map_err(input_error)?;
    validate_id(project).map_err(input_error)?;
    viewer.check_target(origin, project)?;
    let credentials = viewer.credentials(origin)?;
    let root = signed_read(
        Request::new(Method::GET, format!("/nodes/{}", args.root), None),
        origin,
        project,
        &credentials,
    )
    .map_err(|status| failure(format!("dashboard read returned HTTP {status}")))?;
    if root["tree"] != "task" || root["id"] != args.root {
        return Err(input_error(
            "the dashboard requires a readable task subtree",
        ));
    }

    let root_path = root["path"]
        .as_str()
        .filter(|path| path.starts_with("/task/") && crate::validate_path(path).is_ok())
        .ok_or_else(|| input_error("dashboard root path is unavailable"))?;
    viewer.check_path(root_path)?;
    let managed_graph = match env::var("TIX_DASHBOARD_MANAGED_GRAPH") {
        Ok(value) => {
            let mut graph =
                managed_graph::Config::parse(&value, origin, project, &args.root, root_path)
                    .map_err(input_error)?;
            if let Viewer::Delegated(_, scope) = &viewer {
                graph.restrict_to_branches(&scope.branches);
            }
            Some(graph)
        }
        Err(env::VarError::NotPresent) => None,
        Err(_) => return Err(input_error("invalid managed graph observation mapping")),
    };
    drop(credentials);
    let (listener, browser_session) = launch_browser(bind, open_browser, || {
        if let Viewer::Delegated(pointer, _) = &viewer {
            lifecycle::attach(Some(&pointer.profile), std::process::id())?;
        }
        Ok(())
    })?;
    let mut state = View::new(origin, project, &args.root, local.as_ref());
    state.projection.pin_root(root_path);
    state.projection.managed_graph = managed_graph;
    state.ci_actions = args.ci_actions;
    state.local_ci = matches!(viewer, Viewer::LocalCi { .. });
    serve(listener, browser_session, |path, body| {
        let credentials = (path.starts_with("api/") && path != "api/pause")
            .then(|| viewer.credentials(origin).ok())
            .flatten();
        if let Some(target) = path.strip_prefix("api/ci/") {
            return state.ci_reply(target, body, credentials.as_ref());
        }
        state.reply(path, credentials.as_ref())
    })
}

fn launch_browser<L, S>(
    bind: impl FnOnce() -> Result<(L, S, Zeroizing<String>)>,
    open: impl FnOnce(&str) -> Result<()>,
    attach: impl FnOnce() -> Result<()>,
) -> Result<(L, S)> {
    let (listener, session, url) = bind()?;
    open(&url)?;
    drop(url);
    attach()?;
    Ok((listener, session))
}

enum Viewer {
    Delegated(agent::Pointer, lifecycle::DashboardReader),
    Oidc(String, oidc::Config),
    LocalCi {
        profile: String,
        origin: String,
        project: String,
    },
}

impl Viewer {
    fn select(args: &Args, binding: Option<&scope_config::Binding>) -> Result<Self> {
        if let Some(path) = args.viewer_identity.as_deref() {
            if path == Path::new("-") {
                return Err(input_error(
                    "select a provisioned dashboard reader identity file",
                ));
            }
            let pointer = agent::read_pointer(path)?;
            if binding.is_some_and(|binding| {
                binding.profile == pointer.profile || binding.public_key == pointer.public_key
            }) {
                return Err(input_error(
                    "use a dashboard reader separate from the worktree writer",
                ));
            }
            let scope = lifecycle::dashboard_reader(&pointer)?;
            return Ok(Self::Delegated(pointer, scope));
        }
        let name = args
            .viewer_profile
            .as_deref()
            .ok_or_else(|| input_error("select a dashboard viewer"))?;
        let Some(federation::Profile::Oidc(profile)) = federation::Profile::load(name)? else {
            return Err(input_error(
                "the dashboard requires a dedicated OIDC bearer profile",
            ));
        };
        Ok(Self::Oidc(name.into(), profile))
    }

    fn target(&self) -> (&str, Option<&str>) {
        match self {
            Self::Delegated(_, scope) => (&scope.origin, Some(&scope.project)),
            Self::Oidc(_, profile) => (&profile.origin, None),
            Self::LocalCi {
                origin, project, ..
            } => (origin, Some(project)),
        }
    }

    fn check_target(&self, origin: &str, project: &str) -> Result<()> {
        if let Self::Delegated(_, scope) = self
            && (scope.origin.trim_end_matches('/') != origin || scope.project != project)
        {
            return Err(input_error(
                "dashboard target differs from the reader's provisioned project",
            ));
        }
        Ok(())
    }

    fn check_path(&self, path: &str) -> Result<()> {
        if let Self::Delegated(_, scope) = self
            && !scope.branches.iter().any(|branch| path.starts_with(branch))
        {
            return Err(input_error(
                "dashboard root is outside the reader's provisioned task scopes",
            ));
        }
        Ok(())
    }

    fn credentials(&self, origin: &str) -> Result<Credentials> {
        match self {
            Self::Delegated(pointer, _) => agent::pointer_credentials(pointer),
            Self::Oidc(name, profile) => profile.bearer_credentials(name, origin),
            Self::LocalCi { profile, .. } => crate::keystore::load(profile).map(Credentials::Nostr),
        }
    }
}

fn bind() -> Result<(TcpListener, Session, Zeroizing<String>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(failure)?;
    let launch = random_secret()?;
    let session = Session {
        host: listener.local_addr().map_err(failure)?.to_string(),
        base: format!("/{}", random_secret()?.as_str()),
        cookie: random_secret()?,
        launch: Some(launch.clone()),
    };
    let url = Zeroizing::new(format!(
        "http://{}{}/launch?key={}",
        session.host,
        session.base,
        launch.as_str()
    ));
    Ok((listener, session, url))
}

struct View<'a> {
    origin: &'a str,
    project: &'a str,
    projection: Projection,
    invalidation: Invalidation,
    local: Option<&'a local::LocalReader>,
    ci_actions: bool,
    local_ci: bool,
}

impl<'a> View<'a> {
    fn new(
        origin: &'a str,
        project: &'a str,
        root: &str,
        local: Option<&'a local::LocalReader>,
    ) -> Self {
        Self {
            origin,
            project,
            projection: Projection::new(project, root),
            invalidation: Invalidation::default(),
            local,
            ci_actions: false,
            local_ci: false,
        }
    }

    fn reply(&mut self, path: &str, credentials: Option<&Credentials>) -> Reply {
        let Some(target) = path.strip_prefix("api/") else {
            return Reply::empty("404 Not Found");
        };
        if target == "pause" {
            self.clear();
            return Reply::empty("204 No Content");
        }
        if target != "phase"
            && target != "changes"
            && projection::task_target(target).is_none()
            && projection::agents_target(target).is_none()
        {
            return Reply::empty("404 Not Found");
        }
        let Some(credentials) = credentials else {
            self.clear();
            return Reply::empty("503 Service Unavailable");
        };
        if target == "changes" {
            let (changed, live) = self
                .invalidation
                .poll(self.origin, self.project, credentials);
            return Reply::new(
                "200 OK",
                "application/json",
                serde_json::json!({"changed":changed,"live":live}).to_string(),
            );
        }
        match self.projection.view_with_pending(
            target,
            |request| signed_read(request, self.origin, self.project, credentials),
            |run| self.local?.pending(self.origin, self.project, run),
        ) {
            Ok(value) => {
                if let Some(branch) = value["root_path"].as_str() {
                    self.invalidation.select(branch, true);
                } else if let Some(task) = value["task"]["id"].as_str() {
                    self.invalidation.select(task, false);
                }
                Reply::new("200 OK", "application/json", value.to_string())
            }
            Err(status) => {
                self.clear();
                Reply::empty(if status == 404 {
                    "404 Not Found"
                } else {
                    "503 Service Unavailable"
                })
            }
        }
    }

    fn clear(&mut self) {
        self.projection.clear();
        self.invalidation = Invalidation::default();
    }
}

fn serve(
    listener: TcpListener,
    mut session: Session,
    mut reply: impl FnMut(&str, Option<&[u8]>) -> Reply,
) -> Result<()> {
    for stream in listener.incoming() {
        let mut stream = match stream {
            Ok(stream) => stream,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(failure(error)),
        };
        let mut stream = DeadlineStream {
            stream: &mut stream,
            deadline: Instant::now() + IO_LIMIT,
        };
        let _ = session.exchange(&mut stream, &mut reply);
    }
    Ok(())
}

fn signed_read(
    request: Request,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> std::result::Result<serde_json::Value, u16> {
    let url = read_url(&request, origin, project).map_err(|_| 400u16)?;
    signed_exchange(request, &url, credentials)
}

fn signed_exchange(
    request: Request,
    url: &url::Url,
    credentials: &Credentials,
) -> std::result::Result<serde_json::Value, u16> {
    let mut reply = super::http_exchange(
        &request,
        url,
        credentials,
        Some(Instant::now() + READ_LIMIT),
        false,
    )
    .map_err(|_| 503u16)?;
    let status = reply.status();
    match status.as_u16() {
        // The phase fallback must distinguish a missing route from an explicit denial.
        code @ (401 | 403) if request.route.ends_with("/command-executions/latest") => {
            return Err(code);
        }
        403 | 404 => return Err(404),
        code @ (400 | 401 | 409) if request.route.contains("/ci/") => return Err(code),
        410 => {}
        _ if !status.is_success() => return Err(503),
        _ => {}
    }
    let mut bytes = Vec::new();
    reply
        .body_mut()
        .as_reader()
        .take(MAX_REPLY + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| 503u16)?;
    if bytes.len() as u64 > MAX_REPLY {
        return Err(503);
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| 503u16)?;
    if status.as_u16() == 410 {
        return Err(
            if value["code"] == "action_resync" && value["resync"] == true {
                410
            } else {
                503
            },
        );
    }
    Ok(value)
}

const READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(3);
const MAX_REPLY: u64 = 2 * 1024 * 1024;

fn read_url(request: &Request, origin: &str, project: &str) -> Result<url::Url> {
    let route = request.route.split('?').next().unwrap_or_default();
    let parts = route
        .strip_prefix('/')
        .unwrap_or_default()
        .split('/')
        .collect::<Vec<_>>();
    let allowed = match (request.method.as_str(), parts.as_slice()) {
        ("GET", ["tasks", id, "status"]) => {
            validate_id(id).is_ok()
                && matches!(
                    request.route.strip_prefix(route),
                    Some("" | tixology::TASK_STATUS_LATEST_COMMAND_QUERY)
                )
        }
        (
            "GET",
            ["nodes", id]
            | ["tasks", id, "turns" | "actions" | "command-executions"]
            | ["tasks", id, "command-executions", "latest"],
        ) => validate_id(id).is_ok(),
        ("GET", ["watch"]) | ("POST", ["exports", "jsonld"]) => true,
        _ => false,
    };
    if !allowed
        || !tixology::is_read_only(request.method.as_str(), &request.route)
        || tixology::is_foreground_node_detail(request.method.as_str(), &request.route)
    {
        return Err(input_error(
            "dashboard requires an allowed read-only request",
        ));
    }
    request.url(origin, project).map_err(input_error)
}

fn random_secret() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|_| failure("could not generate dashboard session secret"))?;
    Ok(Zeroizing::new(hex::encode(bytes.as_ref())))
}

fn open_browser(url: &str) -> Result<()> {
    let launcher = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let mut child = std::process::Command::new(launcher)
        .env_clear()
        .envs(
            [
                "PATH",
                "HOME",
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS",
            ]
            .into_iter()
            .filter_map(|name| env::var_os(name).map(|value| (name, value))),
        )
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| failure("could not open the dashboard in the system browser"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

struct DeadlineStream<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl DeadlineStream<'_> {
    fn remaining(&self) -> std::io::Result<std::time::Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(IO_LIMIT))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_attachment_requires_successful_browser_startup() {
        use std::cell::Cell;

        let attached = Cell::new(false);
        let attach = || {
            attached.set(true);
            Ok(())
        };
        let bind = || Ok(((), (), Zeroizing::new("http://127.0.0.1".into())));

        assert!(
            launch_browser(
                || Err::<((), (), _), _>(input_error("bind failed")),
                |_| Ok(()),
                attach
            )
            .is_err()
        );
        assert!(!attached.get(), "bind failure cleared the launch window");
        assert!(launch_browser(bind, |_| Err(input_error("open failed")), attach).is_err());
        assert!(!attached.get(), "browser failure cleared the launch window");
        launch_browser(
            bind,
            |_| {
                assert!(!attached.get());
                Ok(())
            },
            attach,
        )
        .unwrap();
        assert!(attached.get());
    }

    #[test]
    fn dashboard_rejects_the_enrolled_writer_before_consulting_the_inventory() {
        let location = tempfile::tempdir().unwrap();
        let identity_path = location.path().join("viewer.json");
        let public = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        std::fs::write(
            &identity_path,
            serde_json::json!({"profile":"viewer","public_key":public}).to_string(),
        )
        .unwrap();
        let args = Args {
            root: "phase".into(),
            viewer_profile: None,
            viewer_identity: Some(identity_path),
            activity_reader: None,
            ci_actions: false,
            local_ci_profile: None,
        };
        let binding = scope_config::Binding {
            origin: "http://127.0.0.1:1".into(),
            project: "project".into(),
            profile: "writer".into(),
            public_key: public.into(),
            checkout_root: None,
        };
        let error = Viewer::select(&args, Some(&binding)).err().unwrap();
        assert!(
            error
                .1
                .to_string()
                .contains("separate from the worktree writer")
        );
    }

    #[test]
    fn the_dashboard_transport_excludes_unrelated_read_endpoints() {
        for route in [
            "/nodes/t?access=foreground",
            "/tasks/t/context",
            "/history/t",
            "/proposals",
            "/secrets/t/status",
        ] {
            let request = Request::new(Method::GET, route, None);
            assert!(read_url(&request, "http://127.0.0.1:1", "project").is_err());
        }
    }

    #[test]
    fn dashboard_status_transport_allows_only_the_exact_enrichment_option() {
        for (query, allowed) in [
            ("", true),
            ("?include=latest-command", true),
            ("?include=other", false),
            ("?include=latest-command&extra=1", false),
            ("?include=latest-command&include=latest-command", false),
            ("?include=latest%2Dcommand", false),
        ] {
            let request = Request::new(Method::GET, format!("/tasks/t/status{query}"), None);
            assert_eq!(
                read_url(&request, "http://127.0.0.1:1", "project").is_ok(),
                allowed,
                "{query}"
            );
        }
    }

    #[test]
    fn malformed_command_cursors_are_rejected_before_the_viewer_is_loaded() {
        let mut view = View::new("http://127.0.0.1:1", "project", "phase", None);
        let cursor = "0123456789abcdef0123456789abcdef";
        for target in [
            format!("task/t/{}", cursor.to_uppercase()),
            format!("task/t/{}", &cursor[1..]),
            "task/t/x?limit=1".to_owned(),
            format!("task/t/{cursor}/extra"),
            format!("agents/t/{cursor}"),
        ] {
            assert_eq!(
                view.reply(&format!("api/{target}"), None).status(),
                "404 Not Found"
            );
        }
        assert_eq!(
            view.reply(&format!("api/task/t/{cursor}"), None).status(),
            "503 Service Unavailable"
        );
    }

    #[test]
    fn command_transport_distinguishes_expiry_and_latest_access_errors() {
        let history = "/tasks/t/command-executions?after=0123456789abcdef0123456789abcdef&limit=20";
        let latest = "/tasks/t/command-executions/latest";
        for (route, status, body, expected) in [
            (
                history,
                "410 Gone",
                r#"{"code":"action_resync","resync":true}"#,
                410,
            ),
            (history, "410 Gone", r#"{"code":"action_retired"}"#, 503),
            (history, "410 Gone", "gone", 503),
            (latest, "401 Unauthorized", "private", 401),
            (latest, "403 Forbidden", "private", 403),
            (latest, "404 Not Found", "private", 404),
            (latest, "503 Service Unavailable", "private", 503),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = std::io::BufReader::new(stream);
                loop {
                    use std::io::BufRead;
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                write!(
                    reader.get_mut(),
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            });
            let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
            let request = Request::new(Method::GET, route, None);
            let result = signed_read(request, &origin, "project", &credentials);
            server.join().unwrap();
            assert_eq!(result, Err(expected));
        }
    }

    #[test]
    fn outbound_requests_refuse_writes_before_connecting() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let request = Request::new(Method::POST, "/tasks/fixture/claim", None);
        let error = read_url(&request, &origin, "project").unwrap_err();
        assert_eq!(error.0, 2);
        assert!(error.1.to_string().contains("read-only"));
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
    }
}
mod projection;

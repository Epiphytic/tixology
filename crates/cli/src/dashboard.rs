mod http;
mod local;
#[cfg(test)]
mod native_tests;

use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::Instant,
};

use super::{
    Credentials, Method, Options, Request, canonical_origin, env, failure, input_error, keystore,
    scope_config, session, validate_id,
};
use clap::Args as ClapArgs;
use zeroize::Zeroizing;

use self::{
    http::{Reply, Session},
    projection::Projection,
};

type Result<T> = std::result::Result<T, super::CliError>;
const IO_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(ClapArgs)]
pub(super) struct Args {
    /// ID of a readable phase or task subtree
    root: String,
    /// Dedicated OIDC bearer profile with a task-subtree read grant
    #[arg(long)]
    viewer_profile: String,
    /// Absolute path to activity.py from a trusted agent-turn plugin
    #[arg(long)]
    activity_reader: Option<std::path::PathBuf>,
}

pub(super) fn run(args: &Args, options: &Options) -> Result<()> {
    if session::active() {
        return Err(input_error(
            "start the dashboard outside the agent signing session",
        ));
    }
    if options.site.is_some() || options.identity_file.is_some() || options.profile.is_some() {
        return Err(input_error(
            "select the dashboard signer with --viewer-profile",
        ));
    }
    validate_id(&args.root).map_err(input_error)?;
    keystore::profile_name(&args.viewer_profile)?;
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
    let Some(crate::federation::Profile::Oidc(viewer)) =
        crate::federation::Profile::load(&args.viewer_profile)?
    else {
        return Err(input_error(
            "the dashboard requires a dedicated OIDC bearer profile",
        ));
    };
    let origin = options
        .origin
        .as_deref()
        .or_else(|| binding.as_ref().map(|binding| binding.origin.as_str()))
        .unwrap_or(&viewer.origin);
    let project = options
        .project
        .as_deref()
        .or_else(|| binding.as_ref().map(|binding| binding.project.as_str()))
        .ok_or_else(|| input_error("the dashboard requires --project or an enrolled checkout"))?;
    let (origin, _) = canonical_origin(origin).map_err(input_error)?;
    validate_id(project).map_err(input_error)?;
    let credentials = viewer.bearer_credentials(&args.viewer_profile, origin)?;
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

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(failure)?;
    let mut browser_session = Session {
        host: listener.local_addr().map_err(failure)?.to_string(),
        base: format!("/{}", random_secret()?.as_str()),
        launch: Some(random_secret()?),
        cookie: random_secret()?,
    };
    let launch_url = Zeroizing::new(format!(
        "http://{}{}/launch?key={}",
        browser_session.host,
        browser_session.base,
        browser_session.launch.as_ref().unwrap().as_str()
    ));
    open_browser(&launch_url)?;
    drop(launch_url);
    let mut projection = Projection::new(project, &args.root);
    for stream in listener.incoming() {
        let mut stream = stream.map_err(failure)?;
        let mut stream = DeadlineStream {
            stream: &mut stream,
            deadline: Instant::now() + IO_LIMIT,
        };
        let _ = browser_session.exchange(&mut stream, |path| {
            let Some(target) = path.strip_prefix("api/") else {
                return Reply::empty("404 Not Found");
            };
            match projection.view_with_pending(
                target,
                |request| signed_read(request, origin, project, &credentials),
                |run| local.as_ref()?.pending(origin, project, run),
            ) {
                Ok(value) => Reply::new("200 OK", "application/json", value.to_string()),
                Err(404) => Reply::empty("404 Not Found"),
                Err(_) => Reply::empty("503 Service Unavailable"),
            }
        });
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
    let mut reply = super::http_exchange(
        &request,
        &url,
        credentials,
        Some(Instant::now() + READ_LIMIT),
        false,
    )
    .map_err(|_| 503u16)?;
    if !reply.status().is_success() {
        return Err(match reply.status().as_u16() {
            401 | 403 | 404 => 404,
            409 => 409,
            _ => 503,
        });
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
    serde_json::from_slice(&bytes).map_err(|_| 503)
}

const READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(3);
const MAX_REPLY: u64 = 2 * 1024 * 1024;

fn read_url(request: &Request, origin: &str, project: &str) -> Result<url::Url> {
    if !tixology::is_read_only(request.method.as_str(), &request.route) {
        return Err(input_error("dashboard requires a read-only request"));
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

use std::time::{Duration, Instant};

use super::super::{
    Clock, Command, Credentials, WatchSocket,
    watch_runtime::{WatchEvent, connect_watch_until, read_watch},
};
use super::read_url;

type Scope = (String, bool);
const PROBE: Duration = Duration::from_millis(4);
const CONNECT: Duration = Duration::from_millis(600);

#[derive(Default)]
pub(super) struct Invalidation {
    scope: Option<Scope>,
    socket: Option<WatchSocket>,
    retry: Option<Instant>,
    failures: u32,
}

impl Invalidation {
    pub(super) fn select(&mut self, selector: &str, branch: bool) {
        if self
            .scope
            .as_ref()
            .is_some_and(|(value, is_branch)| value == selector && *is_branch == branch)
        {
            return;
        }
        *self = Self {
            scope: Some((selector.into(), branch)),
            ..Self::default()
        };
    }

    pub(super) fn poll(
        &mut self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> (bool, bool) {
        if let Some(socket) = self.socket.as_mut() {
            let deadline = Instant::now() + PROBE;
            let mut changed = false;
            for _ in 0..16 {
                match read_watch(socket, Some(deadline), Clock::start()) {
                    Ok(WatchEvent::Text(_)) => changed = true,
                    Ok(WatchEvent::Activity) => {}
                    Ok(WatchEvent::Idle) => return (changed, true),
                    Ok(WatchEvent::Closed) | Err(_) => {
                        self.disconnected();
                        return (true, false);
                    }
                }
            }
            return (changed, true);
        }
        let Some((selector, branch)) = self.scope.as_ref() else {
            return (false, false);
        };
        let now = Instant::now();
        if self.retry.is_some_and(|retry| now < retry) {
            return (false, false);
        }
        let request = Command::Watch(Box::new(crate::WatchArgs {
            task: (!branch).then(|| selector.clone()),
            branch: branch.then(|| selector.clone()),
            queue: None,
            status: None,
            stage: None,
            phase: None,
            cursor: None,
        }));
        let connection = request.request(credentials).ok().and_then(|request| {
            let url = read_url(&request, origin, project).ok()?;
            connect_watch_until(&request, &url, credentials, now + CONNECT).ok()
        });
        if let Some(socket) = connection {
            self.socket = Some(socket);
            self.failures = 0;
            self.retry = None;
            (true, true)
        } else {
            self.disconnected();
            (false, false)
        }
    }

    fn disconnected(&mut self) {
        self.socket = None;
        self.retry = Some(Instant::now() + Duration::from_secs(1 << self.failures.min(3)));
        self.failures = self.failures.saturating_add(1);
    }
}

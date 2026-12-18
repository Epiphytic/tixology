use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    extract::{
        FromRequestParts, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket},
    },
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use rusqlite::Transaction;
use tixology_domain::{PoolEvidence, Request, WatchEvent, WatchFilter};
use tokio::sync::broadcast;

use crate::{
    domain_error, internal_error,
    store::{Store, WatchReader},
};

const BUFFER_CAPACITY: usize = 64;
const MAX_WATCHERS_PER_PROJECT: usize = 64;
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

type Event = Arc<WatchEvent>;
type Projects = HashMap<PathBuf, Weak<ProjectWatch>>;

#[derive(Clone, Default)]
pub(crate) struct WatchHub(Arc<Mutex<Projects>>);

#[derive(Default)]
struct ProjectWatch {
    commit_order: Mutex<()>,
    sender: OnceLock<broadcast::Sender<Event>>,
}

impl WatchHub {
    fn project(&self, path: &Path) -> ProjectHandle {
        let mut projects = self.0.lock().unwrap();
        let entry = projects.entry(path.to_owned()).or_default();
        let watch = entry.upgrade().unwrap_or_else(|| {
            let watch = Arc::new(ProjectWatch::default());
            *entry = Arc::downgrade(&watch);
            watch
        });
        ProjectHandle {
            watch,
            _registration: ProjectRegistration {
                hub: self.clone(),
                path: path.to_owned(),
            },
        }
    }

    pub(crate) fn subscribe(&self, path: &Path) -> Result<Subscription, tixology_domain::Failure> {
        let project = self.project(path);
        let receiver = {
            let _order = project.watch.commit_order.lock().unwrap();
            let sender = project
                .watch
                .sender
                .get_or_init(|| broadcast::channel(BUFFER_CAPACITY).0);
            if sender.receiver_count() >= MAX_WATCHERS_PER_PROJECT {
                return Err(tixology_domain::Failure {
                    status: 429,
                    body: serde_json::json!({"error":"project watch limit reached"}),
                });
            }
            sender.subscribe()
        };
        Ok(Subscription {
            receiver,
            _project: project,
        })
    }

    pub(crate) fn commit(
        &self,
        tx: Transaction<'_>,
        path: &Path,
        events: Vec<WatchEvent>,
    ) -> rusqlite::Result<()> {
        if events.is_empty() {
            return tx.commit();
        }
        // SQLite serializes writers to this project before they reach the lock.
        // Hold it across commit so a later writer cannot publish first.
        let project = self.project(path);
        let _order = project.watch.commit_order.lock().unwrap();
        tx.commit()?;
        if let Some(sender) = project.watch.sender.get() {
            for event in events {
                let _ = sender.send(Arc::new(event));
            }
        }
        Ok(())
    }
}

pub(crate) struct Subscription {
    receiver: broadcast::Receiver<Event>,
    _project: ProjectHandle,
}

struct ProjectHandle {
    // Drop the strong reference before checking if the registry entry is idle.
    watch: Arc<ProjectWatch>,
    _registration: ProjectRegistration,
}

struct ProjectRegistration {
    hub: WatchHub,
    path: PathBuf,
}

impl Drop for ProjectRegistration {
    fn drop(&mut self) {
        let mut projects = self.hub.0.lock().unwrap();
        if projects
            .get(&self.path)
            .is_some_and(|watch| watch.strong_count() == 0)
        {
            projects.remove(&self.path);
        }
    }
}

pub(crate) async fn upgrade(
    mut parts: Parts,
    store: Store,
    project: String,
    request: Request,
    credential_expires_at: Option<i64>,
    evidence: Option<PoolEvidence>,
) -> Response {
    let filter = match WatchFilter::parse(&request.route) {
        Ok(filter) => Arc::new(filter),
        Err(failure) => return domain_error(failure),
    };
    let credential_expires_at = filter.deadline(
        credential_expires_at,
        request.valid_until,
        crate::unix_seconds(),
    );
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let principal = Arc::<str>::from(request.principal);
    let (subscription, reader) = {
        let (principal, filter) = (principal.clone(), filter.clone());
        match tokio::task::spawn_blocking(move || {
            store.subscribe_watch(
                &project,
                &principal,
                &filter,
                request.valid_until,
                credential_expires_at,
                evidence,
            )
        })
        .await
        {
            Ok(Ok(Ok(subscription))) => subscription,
            Ok(Ok(Err(failure))) => return domain_error(failure),
            Ok(Err(error)) => return internal_error(error),
            Err(error) => return internal_error(error),
        }
    };
    ws.max_message_size(1024)
        .max_frame_size(1024)
        .write_buffer_size(0)
        .max_write_buffer_size(8192)
        .on_upgrade(move |socket| {
            deliver(
                socket,
                subscription,
                reader,
                principal,
                filter,
                credential_expires_at,
            )
        })
}

async fn deliver(
    mut socket: WebSocket,
    mut subscription: Subscription,
    mut reader: WatchReader,
    principal: Arc<str>,
    filter: Arc<WatchFilter>,
    credential_expires_at: Option<i64>,
) {
    let managed = filter.is_managed();
    let access_ended = (4003, "access ended");
    let expired = || credential_expires_at.is_some_and(|expires| crate::unix_seconds() >= expires);
    let expiry = wait_for_credential_expiry(credential_expires_at);
    tokio::pin!(expiry);
    let (code, reason) = loop {
        tokio::select! {
            () = &mut expiry => break access_ended,
            frame = socket.recv() => {
                match frame {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => (),
                    Some(Ok(Message::Text(_) | Message::Binary(_))) => break (4002, "unsupported message"),
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                }
            }
            event = subscription.receiver.recv() => {
                // A lagged receiver must reconnect and refresh current status.
                let event = match event {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => break (4013,"refresh required"),
                    Err(broadcast::error::RecvError::Closed) => break (1001,"project closed"),
                };
                if !filter.matches(&event) {
                    continue;
                }
                if expired() {
                    break access_ended;
                }
                let (principal, filter) = (principal.clone(), filter.clone());
                let candidate = event.clone();
                let authorization = tokio::task::spawn_blocking(move || {
                    let result = reader.authorize(&principal, &filter, Some(&candidate));
                    (reader, result)
                });
                let allowed = tokio::select! {
                    () = &mut expiry => break access_ended,
                    result = authorization => result,
                };
                if expired() {
                    break access_ended;
                }
                let (next_reader, result) = match allowed {
                    Ok(result) => result,
                    Err(error) => {
                        eprintln!("authorize watch delivery: {error}");
                        break (4011,"watch unavailable");
                    }
                };
                reader = next_reader;
                match result {
                    Ok(true) => (),
                    Ok(false) => continue,
                    Err(failure) => {
                        if failure.status == StatusCode::FORBIDDEN.as_u16()
                            || (managed && failure.status == StatusCode::NOT_FOUND.as_u16())
                        {
                            break access_ended;
                        }
                        eprintln!("authorize watch delivery: {}", failure.body);
                        break (4011,"watch unavailable");
                    }
                }
                let payload = if managed {
                    r#"{"type":"wake"}"#.to_owned()
                } else if event.path == "/approvals/" {
                    r#"{"status":"approvals"}"#.to_owned()
                } else {
                    serde_json::to_string(event.as_ref()).expect("serialize watch event")
                };
                let sent = tokio::select! {
                    biased;
                    () = &mut expiry => break access_ended,
                    result = tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Text(payload.into()))) => result,
                };
                if !matches!(sent, Ok(Ok(()))) {
                    return;
                }
                if managed {
                    break (1000, "refresh required");
                }
            }
        }
    };
    let frame = CloseFrame {
        code,
        reason: reason.into(),
    };
    let _ = tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Close(Some(frame)))).await;
}

async fn wait_for_credential_expiry(expires_at: Option<i64>) {
    let Some(expires_at) = expires_at else {
        return std::future::pending().await;
    };
    let deadline = UNIX_EPOCH + Duration::from_secs(expires_at.max(0) as u64);
    while let Ok(remaining) = deadline.duration_since(SystemTime::now()) {
        tokio::time::sleep(remaining).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tokio::sync::broadcast::error::TryRecvError;

    fn change(id: usize) -> WatchEvent {
        WatchEvent {
            id: id.to_string(),
            path: format!("/task/{id}/"),
            status: "open".into(),
        }
    }

    #[test]
    fn watch_capacity_recovers_after_disconnect() {
        let hub = WatchHub::default();
        let path = Path::new("capacity");
        let mut watchers: Vec<_> = (0..64).map(|_| hub.subscribe(path).unwrap()).collect();
        assert!(matches!(hub.subscribe(path), Err(e) if e.status == 429));
        assert!(hub.subscribe(Path::new("another")).is_ok());
        watchers.pop();
        assert!(hub.subscribe(path).is_ok());
    }

    #[test]
    fn failed_commit_does_not_publish_watch_events() {
        let hub = WatchHub::default();
        let path = Path::new("watched");
        let mut watch = hub.subscribe(path).unwrap();
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
             CREATE TABLE nodes (id INTEGER PRIMARY KEY);
             CREATE TABLE refs (id INTEGER REFERENCES nodes DEFERRABLE INITIALLY DEFERRED);",
            )
            .unwrap();
        let tx = connection.transaction().unwrap();
        tx.execute("INSERT INTO refs VALUES (1)", []).unwrap();
        assert!(hub.commit(tx, path, vec![change(1)]).is_err());
        assert_eq!(watch.receiver.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn blocked_commit_does_not_delay_another_project() {
        use std::{
            sync::{
                atomic::{AtomicBool, Ordering},
                mpsc,
            },
            thread,
            time::Instant,
        };

        static COMMIT_WAITING: AtomicBool = AtomicBool::new(false);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("blocked.sqlite");
        let hub = WatchHub::default();
        let mut reader = Connection::open(&path).unwrap();
        reader
            .execute("CREATE TABLE nodes (id INTEGER)", [])
            .unwrap();
        let read = reader.transaction().unwrap();
        read.query_row("SELECT count(*) FROM nodes", [], |row| row.get::<_, i64>(0))
            .unwrap();

        thread::scope(|scope| {
            let blocked = scope.spawn(|| {
                let mut writer = Connection::open(&path).unwrap();
                writer
                    .busy_handler(Some(|_| {
                        COMMIT_WAITING.store(true, Ordering::Release);
                        thread::sleep(Duration::from_millis(1));
                        true
                    }))
                    .unwrap();
                let tx = writer
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .unwrap();
                tx.execute("INSERT INTO nodes VALUES (1)", []).unwrap();
                hub.commit(tx, &path, vec![change(1)]).unwrap();
            });

            let deadline = Instant::now() + Duration::from_secs(5);
            while !COMMIT_WAITING.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            let waiting = COMMIT_WAITING.load(Ordering::Acquire);
            let (done, result) = mpsc::channel();
            let hub = &hub;
            scope.spawn(move || {
                let mut other = Connection::open_in_memory().unwrap();
                let tx = other.transaction().unwrap();
                hub.commit(tx, Path::new("independent"), vec![change(2)])
                    .unwrap();
                let _ = done.send(());
            });
            let committed = result.recv_timeout(Duration::from_secs(1)).is_ok();
            read.commit().unwrap();
            blocked.join().unwrap();
            assert!(waiting, "first writer did not reach the blocked commit");
            assert!(committed, "second project could not commit independently");
        });
    }

    #[test]
    fn watch_queue_is_bounded_and_separate_for_each_project() {
        let hub = WatchHub::default();
        let path = Path::new("watched");
        let other_path = Path::new("other");
        let mut watch = hub.subscribe(path).unwrap();
        let mut other = hub.subscribe(other_path).unwrap();
        let mut connection = Connection::open_in_memory().unwrap();
        let tx = connection.transaction().unwrap();
        hub.commit(tx, path, (0..=BUFFER_CAPACITY).map(change).collect())
            .unwrap();
        assert_eq!(watch.receiver.try_recv(), Err(TryRecvError::Lagged(1)));
        assert_eq!(watch.receiver.try_recv().unwrap().id, "1");
        assert_eq!(other.receiver.try_recv(), Err(TryRecvError::Empty));
        drop(watch);
        drop(other);
        assert!(hub.0.lock().unwrap().is_empty());
    }
}

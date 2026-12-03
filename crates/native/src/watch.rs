use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::{
        FromRequestParts, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use rusqlite::Transaction;
use tixology_domain::{Request, WatchEvent, WatchFilter};
use tokio::sync::broadcast;

use crate::{
    domain_error, internal_error,
    store::{self, Store},
};

const BUFFER_CAPACITY: usize = 64;
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

type Event = Arc<WatchEvent>;
type Projects = HashMap<PathBuf, broadcast::Sender<Event>>;

#[derive(Clone, Default)]
pub(crate) struct WatchHub(Arc<HubState>);

#[derive(Default)]
struct HubState {
    projects: Mutex<Projects>,
    commit_order: Mutex<()>,
}

impl WatchHub {
    pub(crate) fn subscribe(&self, path: PathBuf) -> Subscription {
        let receiver = self
            .0
            .projects
            .lock()
            .unwrap()
            .entry(path.clone())
            .or_insert_with(|| broadcast::channel(BUFFER_CAPACITY).0)
            .subscribe();
        Subscription {
            receiver,
            project: ProjectSubscription {
                hub: self.clone(),
                path,
            },
        }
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
        // Hold the lock across commit so a later writer cannot publish first.
        // SQLite serializes writers to each project before they reach this lock.
        let _order = self.0.commit_order.lock().unwrap();
        tx.commit()?;
        let projects = self.0.projects.lock().unwrap();
        if let Some(sender) = projects.get(path) {
            for event in events {
                let _ = sender.send(Arc::new(event));
            }
        }
        Ok(())
    }
}

pub(crate) struct Subscription {
    // Drop the receiver before checking whether the project still has listeners.
    receiver: broadcast::Receiver<Event>,
    project: ProjectSubscription,
}

struct ProjectSubscription {
    hub: WatchHub,
    path: PathBuf,
}

impl Drop for ProjectSubscription {
    fn drop(&mut self) {
        let mut projects = self.hub.0.projects.lock().unwrap();
        if projects
            .get(&self.path)
            .is_some_and(|sender| sender.receiver_count() == 0)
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
) -> Response {
    let filter = match WatchFilter::parse(&request.route) {
        Ok(filter) => Arc::new(filter),
        Err(failure) => return domain_error(failure),
    };
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let principal = Arc::<str>::from(request.principal);
    let subscription = {
        let (principal, filter) = (principal.clone(), filter.clone());
        match tokio::task::spawn_blocking(move || {
            store.subscribe_watch(&project, &principal, &filter, request.valid_until)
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
        .on_upgrade(move |socket| deliver(socket, subscription, principal, filter))
}

async fn deliver(
    mut socket: WebSocket,
    mut subscription: Subscription,
    principal: Arc<str>,
    filter: Arc<WatchFilter>,
) {
    loop {
        tokio::select! {
            frame = socket.recv() => {
                match frame {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => (),
                    Some(Ok(Message::Text(_) | Message::Binary(_))) => break,
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                }
            }
            event = subscription.receiver.recv() => {
                // A lagged receiver must reconnect and refresh current status.
                let Ok(event) = event else { break };
                if !filter.matches(&event) {
                    continue;
                }
                let (path, principal, filter) =
                    (subscription.project.path.clone(), principal.clone(), filter.clone());
                let allowed = tokio::task::spawn_blocking(move || {
                    store::authorized_delivery(&path, &principal, &filter)
                }).await;
                match allowed {
                    Ok(Ok(())) => (),
                    Ok(Err(failure)) if failure.status == StatusCode::FORBIDDEN.as_u16() => break,
                    Ok(Err(failure)) => {
                        eprintln!("authorize watch delivery: {}", failure.body);
                        break;
                    }
                    Err(error) => {
                        eprintln!("authorize watch delivery: {error}");
                        break;
                    }
                }
                let payload = serde_json::to_string(event.as_ref()).expect("serialize watch event");
                if !matches!(tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Text(payload.into()))).await, Ok(Ok(()))) {
                    return;
                }
            }
        }
    }
    let _ = tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Close(None))).await;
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
    fn failed_commit_does_not_publish_watch_events() {
        let hub = WatchHub::default();
        let path = Path::new("watched");
        let mut watch = hub.subscribe(path.to_owned());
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
    fn watch_queue_is_bounded_and_separate_for_each_project() {
        let hub = WatchHub::default();
        let path = Path::new("watched");
        let other_path = Path::new("other");
        let mut watch = hub.subscribe(path.to_owned());
        let mut other = hub.subscribe(other_path.to_owned());
        let mut connection = Connection::open_in_memory().unwrap();
        let tx = connection.transaction().unwrap();
        hub.commit(tx, path, (0..=BUFFER_CAPACITY).map(change).collect())
            .unwrap();
        assert_eq!(watch.receiver.try_recv(), Err(TryRecvError::Lagged(1)));
        assert_eq!(watch.receiver.try_recv().unwrap().id, "1");
        assert_eq!(other.receiver.try_recv(), Err(TryRecvError::Empty));
        drop(watch);
        drop(other);
        assert!(hub.0.projects.lock().unwrap().is_empty());
    }
}

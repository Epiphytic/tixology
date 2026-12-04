use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    extract::{
        FromRequestParts,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use tixology_domain::{MAX_BODY_BYTES, Request, SecretTransport, is_nostr_principal};
use tixology_identity::SecretFrame;
use tokio::sync::broadcast;

use crate::{domain_error, error, store::Store, unix_seconds};

const MAX_SOCKETS_PER_PROJECT: usize = 128;
const MAX_SOCKETS_PER_PRINCIPAL: usize = 8;
const MAX_BUFFERED_FRAMES: usize = 8;

type Key = (String, String);

#[derive(Clone, Default)]
pub(crate) struct Hub(Arc<Mutex<HashMap<Key, broadcast::Sender<Arc<str>>>>>);

struct Receiver {
    hub: Hub,
    key: Key,
    socket: Option<broadcast::Receiver<Arc<str>>>,
}

impl Hub {
    fn subscribe(&self, key: Key) -> Option<Receiver> {
        let mut sockets = self.0.lock().ok()?;
        if sockets
            .get(&key)
            .is_some_and(|sender| sender.receiver_count() >= MAX_SOCKETS_PER_PRINCIPAL)
            || sockets
                .iter()
                .filter(|((project, _), _)| project == &key.0)
                .map(|(_, sender)| sender.receiver_count())
                .sum::<usize>()
                >= MAX_SOCKETS_PER_PROJECT
        {
            return None;
        }
        let socket = sockets
            .entry(key.clone())
            .or_insert_with(|| broadcast::channel(MAX_BUFFERED_FRAMES).0)
            .subscribe();
        Some(Receiver {
            hub: self.clone(),
            key,
            socket: Some(socket),
        })
    }

    fn send(&self, project: &str, recipient: &str, frame: Arc<str>) -> bool {
        self.0.lock().ok().is_some_and(|sockets| {
            sockets
                .get(&(project.to_owned(), recipient.to_owned()))
                .is_some_and(|sender| sender.send(frame).is_ok())
        })
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        if let Ok(mut sockets) = self.hub.0.lock() {
            drop(self.socket.take());
            if sockets
                .get(&self.key)
                .is_some_and(|sender| sender.receiver_count() == 0)
            {
                sockets.remove(&self.key);
            }
        }
    }
}

pub(crate) async fn upgrade(
    mut parts: Parts,
    store: Store,
    hub: Hub,
    project: String,
    deployment: String,
    request: Request,
) -> Response {
    if !is_nostr_principal(&request.principal) {
        return error(StatusCode::FORBIDDEN, "permission denied");
    }
    let Ok(upgrade) = WebSocketUpgrade::from_request_parts(&mut parts, &()).await else {
        return error(
            StatusCode::UPGRADE_REQUIRED,
            "secret relay requires a WebSocket upgrade",
        );
    };
    let principal = request.principal.clone();
    let authorize_store = store.clone();
    let authorize_project = project.clone();
    match tokio::task::spawn_blocking(move || {
        authorize_store.bound_request(
            &authorize_project,
            request,
            None,
            None,
            None,
            tixology_identity::CredentialMechanism::Nostr,
        )
    })
    .await
    {
        Ok(Ok(Ok(_))) => {}
        Ok(Ok(Err(failure))) => return domain_error(failure),
        _ => return error(StatusCode::SERVICE_UNAVAILABLE, "secret relay unavailable"),
    }
    let Some(receiver) = hub.subscribe((project.clone(), principal.clone())) else {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "secret relay connection limit reached",
        );
    };
    upgrade
        .max_message_size(MAX_BODY_BYTES)
        .max_frame_size(MAX_BODY_BYTES)
        .on_upgrade(move |socket| {
            serve(socket, receiver, store, hub, project, deployment, principal)
        })
        .into_response()
}

async fn serve(
    mut socket: WebSocket,
    mut receiver: Receiver,
    store: Store,
    hub: Hub,
    project: String,
    deployment: String,
    principal: String,
) {
    if send(&mut socket, json!({"type":"ready"})).await.is_err() {
        return;
    }
    let fanout = receiver.socket.as_mut().expect("subscribed");
    loop {
        tokio::select! {
            message = socket.recv() => {
                let response = match message {
                    Some(Ok(Message::Text(text))) => {
                        let store = store.clone();
                        let check_project = project.clone();
                        let principal = principal.clone();
                        let deployment = deployment.clone();
                        let checked = tokio::task::spawn_blocking(move || {
                            authorize(&store, &check_project, &deployment, principal, text.as_str())
                        }).await;
                        match checked {
                            Ok(Ok((recipient,request_id,text))) => json!({
                                "type":"accepted","request_id":request_id,
                                "forwarded":hub.send(&project,&recipient,text),
                            }),
                            Ok(Err(status)) => json!({"type":"error","status":status}),
                            Err(_) => json!({"type":"error","status":503}),
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    _ => break,
                };
                if send(&mut socket,response).await.is_err() {
                    break;
                }
            }
            frame = fanout.recv() => {
                let Ok(frame) = frame else { break; };
                if socket.send(Message::Text(frame.as_ref().into())).await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn send(socket: &mut WebSocket, response: Value) -> Result<(), axum::Error> {
    socket
        .send(Message::Text(response.to_string().into()))
        .await
}

fn authorize(
    store: &Store,
    project: &str,
    deployment: &str,
    principal: String,
    text: &str,
) -> Result<(String, String, Arc<str>), u16> {
    let frame: SecretFrame = serde_json::from_str(text).map_err(|_| 400u16)?;
    let now = unix_seconds();
    frame.verify(now).map_err(|_| 403u16)?;
    let (recipe, event) = match &frame {
        SecretFrame::Request { event, .. } => (None, event),
        SecretFrame::Delivery {
            event,
            recipe_version,
            ..
        } => (Some(recipe_version.as_str()), event),
    };
    let binding = serde_json::to_vec(frame.binding()).map_err(|_| 400u16)?;
    let request = Request {
        method: "POST".into(),
        route: String::new(),
        body: Vec::new(),
        principal,
        event_id: String::new(),
        valid_until: frame.binding().expires_at,
        now,
        operator: String::new(),
    };
    let reply = store
        .bound_request(
            project,
            request,
            None,
            Some(SecretTransport::Relay {
                deployment,
                binding: &binding,
                recipe,
                event_id: event.id(),
            }),
            None,
            tixology_identity::CredentialMechanism::Nostr,
        )
        .map_err(|_| 503u16)?
        .map_err(|failure| failure.status)?;
    let recipient = reply.body["recipient"].as_str().ok_or(503u16)?.to_owned();
    let request_id = reply.body["request_id"].as_str().ok_or(503u16)?.to_owned();
    let text = serde_json::to_string(&frame).map_err(|_| 503u16)?;
    Ok((recipient, request_id, Arc::from(text)))
}

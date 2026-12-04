use serde::{Deserialize, Serialize};
use serde_json::json;
use tixology_domain::{
    MAX_BODY_BYTES, Request as DomainRequest, SecretTransport, dispatch_bound_project,
};
use tixology_identity::SecretFrame;
use worker::{
    Error, Response, Result, SqlStorage, WebSocket, WebSocketIncomingMessage, WebSocketPair,
};

use crate::{
    AuthenticatedRequest, AuthoritySnapshot, Project, Sqlite, error_response, failure_response,
    is_nostr_principal, unix_seconds,
};

const RELAY_TAG: &str = "secret-relay";
const MAX_RELAY_SOCKETS: usize = 128;
const MAX_SOCKETS_PER_PRINCIPAL: usize = 8;

#[derive(Serialize, Deserialize)]
pub(super) struct RelaySubscription {
    relay_project: String,
    project_url: String,
    principal: String,
}

pub(super) fn subscription(socket: &WebSocket) -> Option<RelaySubscription> {
    socket.deserialize_attachment().ok().flatten()
}

impl Project {
    pub(super) fn subscribe_relay(
        &self,
        input: AuthenticatedRequest,
        sql: &SqlStorage,
        snapshot: &AuthoritySnapshot,
    ) -> Result<Response> {
        if !input.upgrade {
            return error_response("WebSocket upgrade required", 426);
        }
        if input.mechanism() != tixology_identity::CredentialMechanism::Nostr
            || !is_nostr_principal(&input.principal)
        {
            return error_response("permission denied", 403);
        }
        let now = unix_seconds();
        if now > input.valid_until {
            return error_response("authentication event expired", 401);
        }
        let db = Sqlite(sql);
        if let Err(error) = snapshot.reconcile(&db, now).and_then(|()| {
            dispatch_bound_project(
                &db,
                &input.to_domain(now),
                &input.project,
                now * 1_000_000,
                None,
            )
        }) {
            return failure_response(error);
        }
        let principal_tag = format!("{RELAY_TAG}:{}", input.principal);
        if self.state.get_websockets_with_tag(RELAY_TAG).len() >= MAX_RELAY_SOCKETS
            || self.state.get_websockets_with_tag(&principal_tag).len() >= MAX_SOCKETS_PER_PRINCIPAL
        {
            return error_response("secret relay connection limit reached", 429);
        }
        let pair = WebSocketPair::new()?;
        self.state
            .accept_websocket_with_tags(&pair.server, &[RELAY_TAG, &principal_tag]);
        pair.server.serialize_attachment(RelaySubscription {
            relay_project: input.project,
            project_url: input.project_url,
            principal: input.principal,
        })?;
        pair.server.send(&json!({"type":"ready"}))?;
        Response::from_websocket(pair.client)
    }

    pub(super) async fn relay_message(
        &self,
        sender: WebSocket,
        relay: RelaySubscription,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let reply_error = |status: u16| sender.send(&json!({"type":"error","status":status}));
        let WebSocketIncomingMessage::String(text) = message else {
            return sender.close(Some(1003), Some("secret relay requires text frames"));
        };
        if text.len() > MAX_BODY_BYTES {
            return sender.close(Some(1009), Some("secret relay frame too large"));
        }
        let Ok(frame) = serde_json::from_str::<SecretFrame>(&text) else {
            return reply_error(400);
        };
        if frame.verify(unix_seconds()).is_err() {
            return reply_error(403);
        }
        let text = serde_json::to_string(&frame)?;
        let sql = self.storage.sql();
        self.initialize(&sql)?;
        let snapshot = match self.current_deployment(&sql, &relay.relay_project).await {
            Ok(snapshot) => snapshot,
            Err(_) => return reply_error(503),
        };
        let (snapshot, events) = self.persist_authority(snapshot).await?;
        self.publish(&events).await;
        if matches!(snapshot, AuthoritySnapshot::Pending) {
            return reply_error(503);
        }
        let result = std::rc::Rc::new(std::cell::RefCell::new(None));
        let outcome = result.clone();
        let relay_url = relay.project_url.clone();
        let project = relay.relay_project.clone();
        let transaction = self
            .storage
            .transaction(move |_| async move {
                let now = unix_seconds();
                let (recipe, event) = match &frame {
                    SecretFrame::Request { event, .. } => (None, event),
                    SecretFrame::Delivery {
                        event,
                        recipe_version,
                        ..
                    } => (Some(recipe_version.as_str()), event),
                };
                let binding = serde_json::to_vec(frame.binding())?;
                let request = DomainRequest {
                    method: "POST".into(),
                    route: String::new(),
                    body: Vec::new(),
                    principal: relay.principal,
                    event_id: String::new(),
                    valid_until: frame.binding().expires_at,
                    now,
                    operator: String::new(),
                };
                let db = Sqlite(&sql);
                let reply = snapshot.reconcile(&db, now).and_then(|()| {
                    dispatch_bound_project(
                        &db,
                        &request,
                        &project,
                        now * 1_000_000,
                        Some(SecretTransport::Relay {
                            deployment: &relay_url,
                            binding: &binding,
                            recipe,
                            event_id: event.id(),
                        }),
                    )
                });
                let failed = reply.is_err();
                outcome.replace(Some(reply));
                if failed {
                    Err(Error::from("Secret relay request rejected"))
                } else {
                    Ok(())
                }
            })
            .await;
        let reply = match (transaction, result.take()) {
            (Ok(()), Some(Ok(reply))) => reply,
            (_, Some(Err(failure))) => return reply_error(failure.status),
            _ => return reply_error(503),
        };
        let recipient = reply.body["recipient"]
            .as_str()
            .ok_or_else(|| Error::from("Missing relay recipient"))?;
        let mut forwarded = false;
        for socket in self.state.get_websockets_with_tag(RELAY_TAG) {
            if subscription(&socket).is_some_and(|target| target.principal == recipient)
                && socket.send_with_str(&text).is_ok()
            {
                forwarded = true;
            }
        }
        sender.send(
            &json!({"type":"accepted","request_id":reply.body["request_id"],"forwarded":forwarded}),
        )
    }
}

use super::Project;
use serde_json::Value;
use std::{net::TcpStream, time::Duration};
use tungstenite::{Message, WebSocket, client::IntoClientRequest};

pub struct Watch(WebSocket<TcpStream>);

impl Watch {
    pub fn connect(p: &Project, key: u8, target: &str) -> Self {
        Self::with_header(p, target, &p.signed(key, "GET", target, &[]))
    }

    pub fn with_header(p: &Project, target: &str, auth: &str) -> Self {
        Self::with_profile(p, target, auth, None)
    }

    pub fn with_profile(p: &Project, target: &str, auth: &str, profile: Option<&str>) -> Self {
        let uri = p.0.replacen("http://", "ws://", 1) + target;
        let mut req = uri.into_client_request().unwrap();
        req.headers_mut()
            .insert("Authorization", auth.parse().unwrap());
        if let Some(profile) = profile {
            req.headers_mut()
                .insert("Tixology-Auth-Profile", profile.parse().unwrap());
        }
        let stream = TcpStream::connect(req.uri().authority().unwrap().as_str()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (socket, _) = tungstenite::client(req, stream).unwrap();
        Self(socket)
    }

    pub fn event(&mut self) -> Value {
        loop {
            match self.0.read().unwrap() {
                Message::Text(text) => return serde_json::from_str(&text).unwrap(),
                Message::Ping(_) => self.0.flush().unwrap(),
                other => panic!("unexpected watch frame {other:?}"),
            }
        }
    }

    pub fn expect_access_ended(&mut self) {
        match self.0.read().unwrap() {
            Message::Close(Some(frame)) => assert_eq!(u16::from(frame.code), 4003),
            other => panic!("expected access-ended close frame, got {other:?}"),
        }
    }
}

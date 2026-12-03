use super::Project;
use serde_json::Value;
use std::{io, net::TcpStream, time::Duration};
use tungstenite::{Message, WebSocket, client::IntoClientRequest};

pub struct Watch(WebSocket<TcpStream>);

impl Watch {
    pub fn connect(p: &Project, key: u8, target: &str) -> Self {
        let uri = p.0.replacen("http://", "ws://", 1) + target;
        let mut req = uri.into_client_request().unwrap();
        req.headers_mut().insert(
            "Authorization",
            p.signed(key, "GET", target, &[]).parse().unwrap(),
        );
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

    pub fn expect_quiet_or_closed(&mut self) {
        self.0
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        match self.0.read() {
            Ok(Message::Close(_)) | Err(tungstenite::Error::ConnectionClosed) => (),
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::ConnectionReset
                ) =>
            {
                ()
            }
            other => panic!("watch delivered after access ended: {other:?}"),
        }
    }
}

use std::io::{self, BufRead, BufReader, Read, Write};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const MAX_HEADERS: u64 = 8192;
const MAX_CI_BODY: usize = 16 * 1024;
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

pub(super) struct Session {
    pub(super) host: String,
    pub(super) base: String,
    pub(super) launch: Option<Zeroizing<String>>,
    pub(super) cookie: Zeroizing<String>,
}

pub(super) struct Reply {
    status: &'static str,
    mime: &'static str,
    headers: String,
    body: Vec<u8>,
}

impl Reply {
    pub(super) fn new(status: &'static str, mime: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            mime,
            headers: String::new(),
            body: body.into(),
        }
    }

    pub(super) fn empty(status: &'static str) -> Self {
        Self::new(status, "text/plain", Vec::new())
    }

    #[cfg(test)]
    pub(super) fn status(&self) -> &'static str {
        self.status
    }

    fn write(self, mut stream: impl Write) -> io::Result<()> {
        write!(
            stream,
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
             Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: {POLICY}\r\n\
             X-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\n{}\r\n",
            self.status,
            self.mime,
            self.body.len(),
            self.headers
        )?;
        stream.write_all(&self.body)
    }
}

struct Incoming<'a> {
    method: &'a str,
    target: &'a str,
    headers: Vec<(&'a str, &'a str)>,
}

impl<'a> Incoming<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        let mut lines = text.split("\r\n");
        let mut request = lines.next()?.split(' ');
        let method = request.next()?;
        let target = request.next()?;
        if request.next()? != "HTTP/1.1" || request.next().is_some() {
            return None;
        }
        if !target.starts_with('/') || !target.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(':')?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            let value = value.trim_matches([' ', '\t']);
            if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
                return None;
            }
            headers.push((name, value));
        }
        Some(Self {
            method,
            target,
            headers,
        })
    }

    fn header(&self, name: &str) -> Result<Option<&'a str>, ()> {
        let mut matches = self
            .headers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name));
        let value = matches.next().map(|(_, value)| *value);
        if matches.next().is_some() {
            return Err(());
        }
        Ok(value)
    }
}

impl Session {
    pub(super) fn exchange(
        &mut self,
        mut stream: impl Read + Write,
        data: impl FnOnce(&str, Option<&[u8]>) -> Reply,
    ) -> io::Result<()> {
        let mut headers = Zeroizing::new(Vec::new());
        let mut buffered = BufReader::new(&mut stream);
        let mut reader = (&mut buffered).take(MAX_HEADERS);
        while !headers.ends_with(b"\r\n\r\n") {
            if reader.read_until(b'\n', &mut headers)? == 0 {
                return Reply::empty("400 Bad Request").write(stream);
            }
        }
        let Some(request) = std::str::from_utf8(&headers[..headers.len() - 4])
            .ok()
            .and_then(Incoming::parse)
        else {
            return Reply::empty("400 Bad Request").write(stream);
        };
        let body = if request.method == "POST"
            && request
                .target
                .starts_with(&format!("{}/api/ci/", self.base))
        {
            if request.header("transfer-encoding") != Ok(None)
                || request.header("content-type") != Ok(Some("application/json"))
            {
                return Reply::empty("400 Bad Request").write(stream);
            }
            let Some(length) = request
                .header("content-length")
                .ok()
                .flatten()
                .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|length| (1..=MAX_CI_BODY).contains(length))
            else {
                return Reply::empty("400 Bad Request").write(stream);
            };
            let mut body = Zeroizing::new(vec![0; length]);
            if buffered.read_exact(&mut body).is_err() {
                return Reply::empty("400 Bad Request").write(stream);
            }
            Some(body)
        } else {
            None
        };
        self.dispatch(request, body.as_deref().map(Vec::as_slice), data)
            .write(stream)
    }

    fn dispatch(
        &mut self,
        request: Incoming<'_>,
        body: Option<&[u8]>,
        data: impl FnOnce(&str, Option<&[u8]>) -> Reply,
    ) -> Reply {
        let origin = format!("http://{}", self.host);
        if request.header("host") != Ok(Some(self.host.as_str()))
            || !request
                .header("origin")
                .is_ok_and(|value| value.is_none_or(|v| v == origin))
            || !matches!(
                request.header("sec-fetch-site"),
                Ok(None | Some("same-origin" | "none"))
            )
        {
            return Reply::empty("403 Forbidden");
        }
        if body.is_some() && request.header("origin") != Ok(Some(origin.as_str())) {
            return Reply::empty("403 Forbidden");
        }
        if request.method != "GET" && body.is_none() {
            return Reply::empty("405 Method Not Allowed");
        }
        if body.is_none()
            && (request.header("transfer-encoding") != Ok(None)
                || !matches!(request.header("content-length"), Ok(None | Some("0"))))
        {
            return Reply::empty("400 Bad Request");
        }
        let Some(target) = request
            .target
            .strip_prefix(&self.base)
            .and_then(|path| path.strip_prefix('/'))
        else {
            return Reply::empty("404 Not Found");
        };
        if let Some(key) = target.strip_prefix("launch?key=") {
            if self
                .launch
                .as_ref()
                .is_some_and(|secret| matches_secret(secret, key))
            {
                self.launch = None;
                let mut reply = Reply::empty("303 See Other");
                reply.headers = format!(
                    "Location: {0}/\r\nSet-Cookie: tix_dashboard={1}; Path={0}/; HttpOnly; SameSite=Strict\r\n",
                    self.base,
                    self.cookie.as_str()
                );
                return reply;
            }
            return Reply::empty("404 Not Found");
        }
        let authenticated = request
            .header("cookie")
            .ok()
            .flatten()
            .is_some_and(|header| {
                let mut values = header
                    .split(';')
                    .filter_map(|item| item.trim().strip_prefix("tix_dashboard="));
                values
                    .next()
                    .is_some_and(|value| matches_secret(&self.cookie, value))
                    && values.next().is_none()
            });
        if !authenticated {
            return Reply::empty("404 Not Found");
        }
        match target {
            "" => Reply::new(
                "200 OK",
                "text/html; charset=utf-8",
                include_bytes!("index.html").as_slice(),
            ),
            "dashboard.js" => Reply::new(
                "200 OK",
                "text/javascript; charset=utf-8",
                include_bytes!("dashboard.js").as_slice(),
            ),
            "dashboard.css" => Reply::new(
                "200 OK",
                "text/css; charset=utf-8",
                include_bytes!("dashboard.css").as_slice(),
            ),
            path => data(path, body),
        }
    }
}

fn matches_secret(expected: &str, actual: &str) -> bool {
    bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
}

#[cfg(test)]
mod tests;

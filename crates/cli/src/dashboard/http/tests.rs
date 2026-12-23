use super::*;

struct Exchange<'a> {
    request: std::io::Cursor<&'a [u8]>,
    response: Vec<u8>,
}

impl Read for Exchange<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        self.request.read(output)
    }
}

impl Write for Exchange<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.response.write(data)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn session() -> Session {
    Session {
        host: "127.0.0.1:4321".into(),
        base: "/session".into(),
        launch: Some(Zeroizing::new("one-use".into())),
        cookie: Zeroizing::new("authenticated".into()),
    }
}

fn call(session: &mut Session, method: &str, target: &str, headers: &str) -> String {
    let request = format!("{method} {target} HTTP/1.1\r\n{headers}\r\n");
    let mut exchange = Exchange {
        request: std::io::Cursor::new(request.as_bytes()),
        response: Vec::new(),
    };
    session
        .exchange(&mut exchange, |_, _| Reply::empty("404 Not Found"))
        .unwrap();
    String::from_utf8(exchange.response).unwrap()
}

const HOST: &str = "Host: 127.0.0.1:4321\r\n";
const LAUNCH: &str = "/session/launch?key=one-use";

#[test]
fn launch_secret_is_exchanged_once_and_redirects_without_the_secret() {
    let mut session = session();
    let reply = call(&mut session, "GET", LAUNCH, HOST);
    assert!(reply.starts_with("HTTP/1.1 303"));
    assert!(reply.contains("Location: /session/\r\n"));
    assert!(reply.contains("HttpOnly"));
    assert!(reply.contains("SameSite=Strict"));
    assert!(reply.contains("Path=/session/"));
    assert!(!reply.contains("one-use"));
    assert!(call(&mut session, "GET", LAUNCH, HOST).starts_with("HTTP/1.1 404"));
}

#[test]
fn rejects_foreign_host_origin_and_request_methods() {
    let mut session = session();
    for headers in [
        "Host: example.invalid\r\n",
        "Host: 127.0.0.1:4321\r\nHost: 127.0.0.1:4321\r\n",
        "Host: 127.0.0.1:4321\r\nOrigin: https://example.invalid\r\n",
        "Host: 127.0.0.1:4321\r\nSec-Fetch-Site: cross-site\r\n",
    ] {
        let reply = call(&mut session, "GET", LAUNCH, headers);
        assert!(reply.starts_with("HTTP/1.1 403"));
        assert!(!reply.contains("Access-Control-Allow"));
    }
    assert!(call(&mut session, "POST", LAUNCH, HOST).starts_with("HTTP/1.1 405"));
    assert!(call(&mut session, "GET", LAUNCH, HOST).starts_with("HTTP/1.1 303"));
}

#[test]
fn dashboard_requires_the_cookie_and_disables_caching_referrers_and_inline_scripts() {
    let mut session = session();
    assert!(call(&mut session, "GET", "/session/", HOST).starts_with("HTTP/1.1 404"));
    let headers = format!("{HOST}Cookie: tix_dashboard=authenticated\r\n");
    let reply = call(&mut session, "GET", "/session/", &headers);
    assert!(reply.starts_with("HTTP/1.1 200"));
    assert!(reply.contains("Cache-Control: no-store"));
    assert!(reply.contains("Referrer-Policy: no-referrer"));
    assert!(reply.contains("Content-Security-Policy: default-src 'none'"));
    assert!(!reply.contains("unsafe-inline"));
    assert!(!reply.contains("Access-Control-Allow"));
}

#[test]
fn the_browser_loads_embedded_assets_with_the_dashboard_cookie() {
    let mut session = session();
    for (path, content_type) in [
        ("dashboard.js", "text/javascript"),
        ("dashboard.css", "text/css"),
    ] {
        let route = format!("/session/{path}");
        assert!(call(&mut session, "GET", &route, HOST).starts_with("HTTP/1.1 404"));
        let headers = format!("{HOST}Cookie: tix_dashboard=authenticated\r\n");
        let reply = call(&mut session, "GET", &route, &headers);
        assert!(reply.starts_with("HTTP/1.1 200"));
        assert!(reply.contains(&format!("Content-Type: {content_type}")));
        assert!(reply.contains("Cache-Control: no-store"));
    }
}

#[test]
fn ci_mutation_requires_same_origin_cookie_and_json_content() {
    let target = "/session/api/ci/tasks/t/ci/requests";
    let base = format!(
        "{HOST}Cookie: tix_dashboard=authenticated\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
    );
    for (origin, expected) in [
        ("", "403"),
        ("Origin: https://example.invalid\r\n", "403"),
        ("Origin: http://127.0.0.1:4321\r\n", "404"),
    ] {
        let raw = format!("POST {target} HTTP/1.1\r\n{base}{origin}\r\n{{}}");
        let mut exchange = Exchange {
            request: std::io::Cursor::new(raw.as_bytes()),
            response: Vec::new(),
        };
        session()
            .exchange(&mut exchange, |_, _| Reply::empty("404 Not Found"))
            .unwrap();
        assert!(
            String::from_utf8(exchange.response)
                .unwrap()
                .starts_with(&format!("HTTP/1.1 {expected}"))
        );
    }
}

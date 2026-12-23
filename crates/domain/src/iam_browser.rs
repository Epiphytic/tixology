/// Static assets for the deployment access page. The signed API remains separate.
pub const CSP: &str = "default-src 'none'; script-src 'self' 'sha256-RZkQCCCEBzxsXaWFkGWRjm60nxbor3GRUT/Q42fTCMI='; style-src 'self'; connect-src 'self'; media-src blob:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

pub fn asset(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/v1/deployment/request" => Some((
            "text/html; charset=utf-8",
            include_str!("../assets/access-request.html"),
        )),
        "/v1/deployment/request.js" => Some((
            "text/javascript; charset=utf-8",
            include_str!("../assets/access-request.js"),
        )),
        "/v1/deployment/agent-chat.js" => Some((
            "text/javascript; charset=utf-8",
            include_str!("../assets/agent-chat.js"),
        )),
        "/v1/deployment/request.css" => Some((
            "text/css; charset=utf-8",
            include_str!("../assets/access-request.css"),
        )),
        "/v1/workspace-attachments.js" => Some((
            "text/javascript; charset=utf-8",
            include_str!("../assets/workspace-attachments.js"),
        )),
        "/v1/artifact-links.css" => Some((
            "text/css; charset=utf-8",
            include_str!("../assets/access-request.css"),
        )),
        "/v1/artifact-links" => Some((
            "text/html; charset=utf-8",
            include_str!("../assets/artifact-links.html"),
        )),
        "/v1/artifact-links.js" => Some((
            "text/javascript; charset=utf-8",
            include_str!("../assets/artifact-links.js"),
        )),
        "/v1/deployment/agent-access" => Some((
            "text/html; charset=utf-8",
            include_str!("../assets/agent-access.html"),
        )),
        "/v1/deployment/agent-access.js" => Some((
            "text/javascript; charset=utf-8",
            include_str!("../assets/agent-access.js"),
        )),
        _ => None,
    }
}

pub fn artifact_target(path: &str) -> bool {
    matches!(
        path,
        "/v1/artifact-links"
            | "/v1/artifact-links.js"
            | "/v1/artifact-links.css"
            | "/v1/workspace-attachments.js"
    )
}

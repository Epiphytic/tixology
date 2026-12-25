//! Request syntax shared by native clients and the browser dashboard.

use serde_json::json;
use url::{Host, Url};

mod rdf;
pub use rdf::RdfRead;

pub fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => matches!(host, "localhost" | "localhost."),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip
            .to_ipv4_mapped()
            .map_or_else(|| ip.is_loopback(), |ip| ip.is_loopback()),
        None => false,
    }
}

/// Decode one query component using the HTTP form encoding.
pub fn decode_query_component(component: &str) -> Option<String> {
    if component.contains(['&', '=']) {
        return None;
    }
    let query = format!("value={component}");
    url::form_urlencoded::parse(query.as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
}

pub fn canonical_origin(origin: &str) -> Result<(&str, Url), &'static str> {
    let origin = origin.strip_suffix('/').unwrap_or(origin);
    let parsed = Url::parse(origin).map_err(|_| "expected an HTTP(S) origin")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.origin().ascii_serialization() != origin
    {
        return Err("expected a canonical HTTP(S) origin with no credentials or path");
    }
    if parsed.scheme() == "http" && !is_loopback(&parsed) {
        return Err("HTTPS is required for non-loopback origins");
    }
    Ok((origin, parsed))
}

pub fn project_url(origin: &str, project: &str, route: &str) -> Result<Url, &'static str> {
    if !id(project) {
        return Err("id must contain 1 to 128 ASCII letters, digits, hyphens, or underscores");
    }
    let (origin, _) = canonical_origin(origin)?;
    if !route.starts_with('/') || route.starts_with("//") {
        return Err("expected a project-relative route beginning with /");
    }
    let requested = format!("{origin}/projects/{project}{route}");
    let url = Url::parse(&requested).map_err(|_| "invalid project route")?;
    if url.fragment().is_some() || url.as_str() != requested {
        return Err("route contains a fragment or requires URL normalization");
    }
    Ok(url)
}

pub(crate) fn id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn task_branch(value: &str) -> bool {
    value == "/task/"
        || value.len() <= 1024
            && value
                .strip_prefix("/task/")
                .and_then(|tail| tail.strip_suffix('/'))
                .is_some_and(|tail| {
                    tail.split('/').all(|part| {
                        !part.is_empty()
                            && part.bytes().all(|b| {
                                b.is_ascii_lowercase()
                                    || b.is_ascii_digit()
                                    || matches!(b, b'-' | b'_')
                            })
                    })
                })
}

fn dashboard_branch(value: &str) -> bool {
    task_branch(value)
        || value
            .strip_prefix("/spec/")
            .is_some_and(|tail| task_branch(&format!("/task/{tail}")))
}

fn lower_hex(value: &str, size: usize) -> bool {
    value.len() == size
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Browser surface. No arbitrary routes or method arguments are accepted.
pub enum Operation {
    Rdf(RdfRead),
    Task {
        id: String,
    },
    Tasks {
        branch: String,
        limit: u8,
    },
    DashboardAccess {
        scope: String,
    },
    DashboardRead {
        scope: String,
        limit: u8,
    },
    DashboardStatus {
        scope: String,
        limit: u8,
    },
    DashboardTask {
        scope: String,
        id: String,
    },
    DashboardPhase {
        scope: String,
        phase: String,
        limit: u8,
    },
    InvitationPreview {
        invitation_id: String,
        secret: String,
    },
    Pair {
        invitation_id: String,
        secret: String,
    },
    InvitationReceipt {
        invitation_id: String,
    },
}

pub struct Route {
    pub method: &'static str,
    pub path: String,
    pub body: Vec<u8>,
}

impl Operation {
    /// Accept only the four RDF read actions and their JSON request fields.
    pub fn rdf(action: &str, body: &str) -> Result<Self, &'static str> {
        RdfRead::parse(action, body).map(Self::Rdf)
    }

    /// Build a bounded RDF read for server-side schema validation.
    pub fn rdf_for_server_validation(action: &str, body: &str) -> Result<Self, &'static str> {
        RdfRead::bounded(action, body).map(Self::Rdf)
    }

    /// Compile an operation for a trusted same-origin browser context.
    pub fn route(self, project: &str) -> Result<Route, &'static str> {
        if !id(project) {
            return Err("invalid dashboard project");
        }
        let (method, route, body) = match self {
            Self::Rdf(read) => read.into_route(),
            Self::Task { id: value } if id(&value) => {
                ("GET", format!("/nodes/{value}"), Vec::new())
            }
            Self::Tasks { branch, limit } if task_branch(&branch) && (1..=100).contains(&limit) => {
                (
                    "POST",
                    "/tasks/list".into(),
                    json!({"path": branch, "limit": limit})
                        .to_string()
                        .into_bytes(),
                )
            }
            Self::DashboardAccess { scope } if dashboard_branch(&scope) => (
                "POST",
                "/dashboard/access".into(),
                json!({"scope":scope}).to_string().into_bytes(),
            ),
            Self::DashboardRead { scope, limit }
                if dashboard_branch(&scope) && (1..=25).contains(&limit) =>
            {
                (
                    "POST",
                    "/dashboard/read".into(),
                    json!({"scope":scope,"limit":limit})
                        .to_string()
                        .into_bytes(),
                )
            }
            Self::DashboardStatus { scope, limit }
                if dashboard_branch(&scope) && (1..=100).contains(&limit) =>
            {
                (
                    "POST",
                    "/dashboard/status".into(),
                    json!({"scope":scope,"limit":limit})
                        .to_string()
                        .into_bytes(),
                )
            }
            Self::DashboardTask { scope, id: value } if dashboard_branch(&scope) && id(&value) => (
                "POST",
                "/dashboard/task".into(),
                json!({"scope":scope,"id":value}).to_string().into_bytes(),
            ),
            Self::DashboardPhase {
                scope,
                phase,
                limit,
            } if dashboard_branch(&scope) && id(&phase) && (1..=100).contains(&limit) => (
                "POST",
                "/dashboard/phase".into(),
                json!({"scope":scope,"phase":phase,"limit":limit})
                    .to_string()
                    .into_bytes(),
            ),
            Self::InvitationPreview {
                invitation_id,
                secret,
            } if lower_hex(&invitation_id, 32) && lower_hex(&secret, 64) => (
                "POST",
                "/dashboard/invitations/preview".into(),
                json!({"invitation_id":invitation_id,"secret":secret})
                    .to_string()
                    .into_bytes(),
            ),
            Self::Pair {
                invitation_id,
                secret,
            } if lower_hex(&invitation_id, 32) && lower_hex(&secret, 64) => (
                "POST",
                "/dashboard/invitations/pair".into(),
                json!({"invitation_id": invitation_id, "secret": secret})
                    .to_string()
                    .into_bytes(),
            ),
            Self::InvitationReceipt { invitation_id } if lower_hex(&invitation_id, 32) => (
                "POST",
                "/dashboard/invitations/receipt".into(),
                json!({"invitation_id": invitation_id})
                    .to_string()
                    .into_bytes(),
            ),
            _ => return Err("invalid dashboard operation"),
        };
        Ok(Route {
            method,
            path: format!("/projects/{project}{route}"),
            body,
        })
    }
}

pub struct Request {
    route: Route,
    url: Url,
}

impl Request {
    pub fn new(origin: &str, project: &str, operation: Operation) -> Result<Self, &'static str> {
        let route = operation.route(project)?;
        let (origin, _) = canonical_origin(origin)?;
        let url =
            Url::parse(&format!("{origin}{}", route.path)).map_err(|_| "invalid project route")?;
        Ok(Self { route, url })
    }

    pub fn method(&self) -> &'static str {
        self.route.method
    }
    pub fn url(&self) -> &Url {
        &self.url
    }
    pub fn body(&self) -> &[u8] {
        &self.route.body
    }
}

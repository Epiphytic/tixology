use serde::Deserialize;
use serde_json::json;

use super::{Credentials, Method, Reply, Request, View, signed_exchange, signed_read, validate_id};

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn paging(query: &str, max_limit: u64) -> bool {
    let mut seen = std::collections::BTreeSet::new();
    !query.is_empty()
        && query.split('&').all(|part| {
            let Some((name, value)) = part.split_once('=') else {
                return false;
            };
            if !seen.insert(name) || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            match (name, value.parse::<u64>()) {
                ("after", Ok(n)) => n <= i64::MAX as u64,
                ("limit", Ok(n)) => (1..=max_limit).contains(&n),
                _ => false,
            }
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    revision: i32,
    plan_sha256: String,
    check_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancellation {
    generation: i32,
    state: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rerun {
    run_id: String,
}

fn grant<'a>(target: &'a str, body: Option<&[u8]>) -> Option<(&'a str, Request)> {
    let (path, query) = target
        .split_once('?')
        .map_or((target, None), |(p, q)| (p, Some(q)));
    let parts = path.split('/').collect::<Vec<_>>();
    let ["tasks", task, "ci", "requests", rest @ ..] = parts.as_slice() else {
        return None;
    };
    validate_id(task).ok()?;
    if rest == ["latest"] && body.is_none() && query.is_none() {
        return Some((task, Request::new(Method::GET, format!("/{target}"), None)));
    }

    if rest.first().is_some_and(|request| !digest(request)) {
        return None;
    }

    if let Some(body) = body {
        if query.is_some() {
            return None;
        }
        match rest {
            [] => {
                let input: Selection = serde_json::from_slice(body).ok()?;
                if input.revision <= 0
                    || !digest(&input.plan_sha256)
                    || !(1..=32).contains(&input.check_ids.len())
                    || input.check_ids.iter().any(|id| {
                        id.is_empty()
                            || id.len() > 128
                            || !id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"./_-".contains(&b))
                    })
                {
                    return None;
                }
            }
            [_, "attempts", run] if validate_id(run).is_ok() => {
                let input: Cancellation = serde_json::from_slice(body).ok()?;
                if input.generation < 0 || input.state != "cancelled" {
                    return None;
                }
            }
            [_, "reruns"] => {
                let input: Rerun = serde_json::from_slice(body).ok()?;
                if !digest(&input.run_id) {
                    return None;
                }
            }
            _ => return None,
        }
        return Some((
            task,
            Request::new(Method::POST, format!("/{target}"), Some(body.to_vec())),
        ));
    }

    let allowed = match rest {
        [] | [_, "attempts" | "runs"] => query.is_none_or(|value| paging(value, 100)),
        [_] | [_, "plan" | "dispatch"] => query.is_none(),
        [_, "runs", run] => validate_id(run).is_ok() && query.is_none(),
        [_, "runs", run, "logs"] => {
            validate_id(run).is_ok() && query.is_none_or(|value| paging(value, 4))
        }
        _ => false,
    };
    allowed.then(|| (*task, Request::new(Method::GET, format!("/{target}"), None)))
}

impl View<'_> {
    pub(super) fn ci_reply(
        &self,
        target: &str,
        body: Option<&[u8]>,
        credentials: Option<&Credentials>,
    ) -> Reply {
        let Some(credentials) = credentials else {
            return Reply::empty("503 Service Unavailable");
        };
        if body.is_some() && !self.ci_actions {
            return Reply::empty("403 Forbidden");
        }
        let Some((task, request)) = grant(target, body) else {
            return Reply::empty("404 Not Found");
        };
        let selecting = target.ends_with("/ci/requests");
        if body.is_some() && !selecting && !(self.local_ci && credentials.is_nostr()) {
            return Reply::empty("403 Forbidden");
        }
        let response = self
            .projection
            .authorize_ci_task(task, |request| {
                signed_read(request, self.origin, self.project, credentials)
            })
            .and_then(|()| {
                let url = request.url(self.origin, self.project).map_err(|_| 400u16)?;
                signed_exchange(request, &url, credentials)
            });
        match response {
            Ok(mut value) => {
                if target
                    .split('?')
                    .next()
                    .is_some_and(|path| path.ends_with("/ci/requests"))
                    && body.is_none()
                {
                    value["ci_actions"] = json!(self.ci_actions);
                    value["ci_operator_actions"] =
                        json!(self.ci_actions && self.local_ci && credentials.is_nostr());
                }
                Reply::new("200 OK", "application/json", value.to_string())
            }
            Err(400) => Reply::empty("400 Bad Request"),
            Err(401 | 403) => Reply::empty("403 Forbidden"),
            Err(404) => Reply::empty("404 Not Found"),
            Err(409) => Reply::empty("409 Conflict"),
            Err(_) => Reply::empty("503 Service Unavailable"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ci_scope_rejects_a_readable_sibling_and_root_path_drift() {
        let mut projection = super::super::Projection::new("project", "root");
        projection.pin_root("/task/selected/");
        let authorize = |id, root_path| {
            projection.authorize_ci_task(id, |req| {
                let node = req.route.strip_prefix("/nodes/").unwrap();
                let path = match node {
                    "root" => root_path,
                    "child" => "/task/selected/child/",
                    _ => "/task/selected-other/",
                };
                Ok(json!({"id":node,"tree":"task","path":path,"title":"Fixture"}))
            })
        };
        assert!(authorize("child", "/task/selected/").is_ok());
        assert_eq!(authorize("sibling", "/task/selected/"), Err(404));
        assert_eq!(authorize("child", "/task/moved/"), Err(404));
    }

    #[test]
    fn ci_moderation_requires_explicit_local_nostr_identity() {
        let digest = "a".repeat(64);
        let target = format!("tasks/t/ci/requests/{digest}/reruns");
        let body = format!(r#"{{"run_id":"{digest}"}}"#);
        let token = Credentials::Jwt {
            token: String::from("fixture").into(),
            dpop_secret: None,
        };
        let mut view = View::new("http://127.0.0.1:1", "project", "t", None);
        view.ci_actions = true;
        for local in [false, true] {
            view.local_ci = local;
            assert_eq!(
                view.ci_reply(&target, Some(body.as_bytes()), Some(&token))
                    .status(),
                "403 Forbidden"
            );
        }
    }

    #[test]
    fn ci_routes_allow_only_exact_operations_and_bounded_cursors() {
        let base = "tasks/t/ci/requests";
        let detail = format!("{base}/{}", "a".repeat(64));
        assert!(grant(&format!("{base}/latest"), None).is_some());
        assert!(grant(&format!("{base}/latest?limit=1"), None).is_none());
        assert!(grant(&format!("{base}/latest/runs"), None).is_none());
        assert!(grant(&format!("{base}?after=42&limit=2"), None).is_some());
        assert!(grant(&format!("{base}?after=42&after=43"), None).is_none());
        assert!(grant(&format!("{detail}/runs/run/logs?limit=5"), None).is_none());
        assert!(grant(&format!("{detail}/runs/run/logs?after=3&limit=4"), None).is_some());
        assert!(grant(&format!("{detail}/runs/run/logs"), Some(b"{}")).is_none());
        assert!(grant("tasks/t%2fother/ci/requests", None).is_none());
        let attempt = format!("{detail}/attempts/run");
        assert!(grant(&attempt, Some(br#"{"generation":3,"state":"cancelled"}"#)).is_some());
        assert!(grant(&attempt, Some(br#"{"generation":3,"state":"running"}"#)).is_none());
    }
}

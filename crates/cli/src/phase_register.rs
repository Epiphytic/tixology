use clap::Args;
use serde_json::json;

use crate::{
    CliError, Credentials, Request, failure, input_error,
    scoped_operation::{self, Reply, SendError},
    unknown_outcome, validate_id, validate_path,
};

#[derive(Args)]
#[command(
    after_long_help = "Registration requires scoped workflow approval authority on the chosen path. The path may contain no tasks.\n\n  tix phase register release --path /task/release/\n  tix phase status release\n\nIf registration returns HTTP 409, inspect the phase with phase status before retrying."
)]
pub(crate) struct Register {
    id: String,
    /// Canonical non-root task path, for example /task/release/
    #[arg(long)]
    path: String,
}

impl Register {
    pub(crate) fn run(
        self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> Result<(), CliError> {
        self.apply(|request| scoped_operation::classified(request, origin, project, credentials))
    }

    fn apply(self, send: impl FnOnce(Request) -> Result<Reply, SendError>) -> Result<(), CliError> {
        validate_id(&self.id).map_err(input_error)?;
        validate_path(&self.path).map_err(input_error)?;
        if !self.path.starts_with("/task/") || self.path == "/task/" {
            return Err(input_error(
                "phase registration requires a non-root /task/ subtree",
            ));
        }
        let unknown = || {
            unknown_outcome(format!(
                "inspect phase {} with tix phase status before retrying registration",
                self.id
            ))
        };
        let reply = send(Request::post(
            "/phases",
            json!({"id":self.id,"path":self.path}),
        ))
        .map_err(|error| {
            if error.uncertain {
                unknown()
            } else {
                error.error
            }
        })?;
        match reply.status {
            403 | 404 => {
                return Err(failure(format!(
                    "HTTP {}: register a valid non-root task path, which may contain no tasks. Request scoped workflow approval authority on {}",
                    reply.status, self.path
                )));
            }
            409 => {
                return Err(failure(
                    "HTTP 409: phase ID or path already exists or contains protected work; check tix phase status",
                ));
            }
            408 | 429 | 500..=599 => return Err(unknown()),
            200..=299 => {}
            status => {
                return Err(failure(format!(
                    "HTTP {status}: phase registration rejected"
                )));
            }
        }
        let body = reply.ok().map_err(|_| unknown())?;
        if body["id"] != self.id || body["path"] != self.path {
            return Err(unknown());
        }
        scoped_operation::print(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ux_stage_two_phase_registration_binds_path_and_explains_permissions() {
        let args = Register {
            id: "phase".into(),
            path: "/task/phase/".into(),
        };
        let (code, error) = args
            .apply(|request| {
                assert_eq!(request.method, crate::Method::POST);
                assert_eq!(request.route, "/phases");
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(request.body.as_ref().unwrap())
                        .unwrap(),
                    json!({"id":"phase","path":"/task/phase/"})
                );
                Ok(Reply {
                    status: 403,
                    body: None,
                })
            })
            .unwrap_err();
        assert_eq!(code, 1);
        assert!(
            error
                .to_string()
                .contains("scoped workflow approval authority on /task/phase/")
        );
        for path in ["/task/", "/spec/phase/", "/task/phase"] {
            assert_eq!(
                Register {
                    id: "phase".into(),
                    path: path.into()
                }
                .apply(|_| panic!("invalid path reached HTTP"))
                .unwrap_err()
                .0,
                2
            );
        }
    }
}

#[cfg(test)]
mod send_failure_tests {
    use super::*;

    #[test]
    fn ux_phase_preserves_presend_guidance_but_holds_ambiguous_registration() {
        let args = || Register {
            id: "phase".into(),
            path: "/task/phase/".into(),
        };
        let (code, error) = args()
            .apply(|_| {
                Err(SendError {
                    error: failure("signing session is unavailable or has expired"),
                    uncertain: false,
                })
            })
            .unwrap_err();
        assert_eq!(code, 1);
        assert_eq!(
            error.to_string(),
            "signing session is unavailable or has expired"
        );
        let (code, error) = args()
            .apply(|_| {
                Err(SendError {
                    error: failure("transport disconnected"),
                    uncertain: true,
                })
            })
            .unwrap_err();
        assert_eq!(code, 3);
        assert!(error.to_string().contains("tix phase status"));
    }
}

use clap::Args;
use serde_json::{Value, json};

use crate::{
    CliError, Credentials, Request, failure, input_error,
    scoped_operation::{self, Reply, SendError},
    unknown_outcome, validate_id,
};

#[derive(Args)]
pub(crate) struct Retire {
    #[arg(value_name = "PHASE_ID")]
    id: String,
    #[arg(long, value_name = "REPLACEMENT_PHASE_ID")]
    superseded_by: Option<String>,
    #[arg(long)]
    reason: String,
    #[arg(long, required = true)]
    evidence: Vec<String>,
}

impl Retire {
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
        let reason = self.reason.trim();
        if reason.is_empty() || reason.len() > 4096 {
            return Err(input_error("reason must contain 1 to 4096 bytes"));
        }
        let evidence: Vec<_> = self.evidence.iter().map(|entry| entry.trim()).collect();
        if !(1..=16).contains(&evidence.len())
            || evidence
                .iter()
                .any(|entry| entry.is_empty() || entry.len() > 4096)
        {
            return Err(input_error(
                "provide 1 to 16 evidence entries of 1 to 4096 bytes each",
            ));
        }
        let mut body = json!({"reason":reason,"evidence":evidence});
        if let Some(replacement) = self.superseded_by {
            validate_id(&replacement).map_err(input_error)?;
            if replacement == self.id {
                return Err(input_error("phase cannot supersede itself"));
            }
            body["superseded_by_phase_id"] = Value::String(replacement);
        }
        let unknown = || {
            unknown_outcome(format!(
                "inspect phase {} with tix phase status before retrying retirement",
                self.id
            ))
        };
        let reply =
            send(Request::post(format!("/phases/{}/retire", self.id), body)).map_err(|error| {
                if error.uncertain {
                    unknown()
                } else {
                    error.error
                }
            })?;
        match reply.status {
            403 => {
                return Err(failure(
                    "HTTP 403: phase retirement requires scoped workflow approval authority",
                ));
            }
            404 => {
                return Err(failure(
                    "HTTP 404: check that the phase and any replacement exist and are readable",
                ));
            }
            409 => {
                let detail = reply
                    .body
                    .as_ref()
                    .and_then(|body| body["error"].as_str())
                    .unwrap_or("phase retirement conflicts with current workflow state");
                return Err(failure(format!(
                    "HTTP 409: {detail}. Check tix phase status"
                )));
            }
            408 | 429 | 500..=599 => return Err(unknown()),
            200..=299 => {}
            status => return Err(failure(format!("HTTP {status}: phase retirement rejected"))),
        }
        let body = reply.ok().map_err(|_| unknown())?;
        if body["id"] != self.id || body["retired"] != true {
            return Err(unknown());
        }
        scoped_operation::print(&body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_retire_parses_repeatable_evidence_and_optional_replacement() {
        use crate::Options;
        use clap::Parser;

        let args = ["tix", "phase", "retire", "old", "--reason", "Moved"];
        assert!(Options::try_parse_from(args).is_err());
        Options::try_parse_from(args.into_iter().chain([
            "--evidence",
            "one",
            "--evidence",
            "two",
            "--superseded-by",
            "new",
        ]))
        .unwrap();
        Options::try_parse_from(args.into_iter().chain(["--evidence", "one"])).unwrap();
    }

    fn args() -> Retire {
        Retire {
            id: "old".into(),
            superseded_by: Some("new".into()),
            reason: " Moved ".into(),
            evidence: vec![" first ".into(), "second".into()],
        }
    }

    #[test]
    fn phase_retire_validates_before_sending() {
        for invalid in [
            Retire {
                reason: " ".into(),
                ..args()
            },
            Retire {
                evidence: vec![" ".into()],
                ..args()
            },
            Retire {
                evidence: vec![],
                ..args()
            },
            Retire {
                superseded_by: Some("old".into()),
                ..args()
            },
        ] {
            assert_eq!(
                invalid
                    .apply(|_| panic!("invalid input reached HTTP"))
                    .unwrap_err()
                    .0,
                2
            );
        }
    }

    #[test]
    fn phase_retire_sends_trimmed_body_and_reports_http_failures() {
        for (status, code) in [(403, 1), (404, 1), (409, 1), (408, 3), (429, 3), (500, 3)] {
            let (actual, error) = args().apply(|request| {
                assert_eq!(request.method, crate::Method::POST);
                assert_eq!(request.route, "/phases/old/retire");
                assert_eq!(serde_json::from_slice::<Value>(request.body.as_ref().unwrap()).unwrap(),
                    json!({"reason":"Moved","evidence":["first","second"],"superseded_by_phase_id":"new"}));
                Ok(Reply { status, body: Some(json!({"error":"phase is retired"})) })
            }).unwrap_err();
            assert_eq!(actual, code);
            if code == 1 {
                assert!(error.to_string().contains(&format!("HTTP {status}")));
            } else {
                assert!(error.to_string().contains("tix phase status"));
            }
        }
        Retire {
            superseded_by: None,
            ..args()
        }
        .apply(|request| {
            assert_eq!(
                serde_json::from_slice::<Value>(request.body.as_ref().unwrap()).unwrap(),
                json!({"reason":"Moved","evidence":["first","second"]})
            );
            Ok(Reply {
                status: 200,
                body: Some(json!({"id":"old","retired":true})),
            })
        })
        .unwrap();
    }
}

use passkey_verify::{
    AuthenticationResponse, Credential, Flow, RegistrationResponse, RelyingParty, base64url,
    from_base64url,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Db, Failure, MAX_BODY_BYTES, is_nostr_principal};

pub const PASSKEY_MIGRATION: &str = include_str!("../../../migrations/passkeys.sql");
pub const PASSKEY_ASSET: &str = include_str!("../assets/passkeys.html");
pub const PASSKEY_CSP: &str = "default-src 'none'; connect-src 'self'; script-src 'sha256-SioAXT2+tfA18eiIX4YVppsjV6AjTkdkXBR1qyXfNs4='; style-src 'sha256-nqstTmPajo1wHK51VlKjlVQOE8AXHnnPUvEkx6rbuGU='; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const COOKIE: &str = "tix_passkey";
const CEREMONY_SECONDS: i64 = 180;
const SESSION_SECONDS: i64 = 3600;

#[derive(Clone, Serialize, Deserialize)]
pub struct PasskeyRequest {
    pub method: String,
    pub route: String,
    pub body: Vec<u8>,
    pub origin: String,
    pub now: i64,
    pub signed_account: Option<String>,
    #[serde(default)]
    pub session_authorization: Option<String>,
    pub session: Option<String>,
    pub client: Option<String>,
}

pub struct PasskeyResponse {
    pub body: Value,
    pub cookie: Option<String>,
}

impl PasskeyRequest {
    pub fn verified_account(&mut self, authorization: Option<&str>) {
        if self.route.starts_with("/agent-sessions/")
            || self.route.starts_with("/conversations/")
            || self.route.starts_with("/listener-pairings/")
        {
            self.session_authorization = authorization.map(str::to_owned);
            return;
        }
        if matches!(
            self.route.as_str(),
            "/register/finish" | "/revoke" | "/inventory"
        ) {
            self.signed_account = authorization.and_then(|header| {
                tixology_identity::verify(
                    header,
                    &format!("{}/v1/passkeys{}", self.origin, self.route),
                    &self.method,
                    &self.body,
                    self.now,
                )
                .ok()
                .map(|proof| proof.principal)
            });
        }
    }

    pub fn read_cookie(&mut self, header: Option<&str>) {
        let Some(header) = header else { return };
        let mut values = header.split(';').filter_map(|entry| {
            let (name, value) = entry.trim().split_once('=')?;
            (name == COOKIE).then_some(value)
        });
        if let Some(value) = values.next()
            && values.next().is_none()
            && value.len() == 43
            && from_base64url(value).is_ok()
        {
            self.session = Some(value.to_owned());
        }
    }

    fn cookie(&self, value: &str, age: i64) -> String {
        let secure = if self.origin.starts_with("https://") {
            "; Secure"
        } else {
            ""
        };
        format!(
            "{COOKIE}={value}; Path=/v1/passkeys; HttpOnly; SameSite=Strict; Max-Age={age}{secure}"
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    account: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    account: String,
    challenge: String,
    credential: Value,
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

fn random() -> Result<String, Failure> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Failure::internal())?;
    Ok(base64url(&bytes))
}

fn rp(origin: &str) -> Result<RelyingParty, Failure> {
    let url = url::Url::parse(origin).map_err(|_| Failure::forbidden())?;
    let host = url.domain().ok_or_else(Failure::forbidden)?;
    if url.origin().ascii_serialization() != origin
        || !(url.scheme() == "https" || (url.scheme() == "http" && host == "localhost"))
    {
        return Err(Failure::forbidden());
    }
    let mut rp = RelyingParty::new(host, origin);
    rp.accept_unverified_attestation = false;
    rp.algorithms = vec![passkey_verify::Algorithm::Es256];
    Ok(rp)
}

fn reserve_ceremony(db: &dyn Db, req: &PasskeyRequest, purpose: &str) -> Result<(), Failure> {
    let window = req.now.div_euclid(CEREMONY_SECONDS);
    let client = req.client.as_deref().unwrap_or("unclassified");
    let limit = if client.starts_with("edge:") { 128 } else { 32 };
    query(
        db,
        "DELETE FROM passkey_ceremony_limits WHERE window < ?1",
        &[json!(window)],
    )?;
    if query(
        db,
        "INSERT INTO passkey_ceremony_limits VALUES (?1, ?2, ?3, 1)
         ON CONFLICT(bucket, purpose, window) DO UPDATE SET issued=issued+1
         WHERE issued < ?4 RETURNING issued",
        &[
            json!(digest(client)),
            json!(purpose),
            json!(window),
            json!(limit),
        ],
    )?
    .is_empty()
    {
        return Err(Failure::new(429, "passkey ceremony rate limit reached"));
    }
    Ok(())
}

fn begin(
    db: &dyn Db,
    req: &PasskeyRequest,
    rp: &RelyingParty,
    purpose: &str,
) -> Result<PasskeyResponse, Failure> {
    reserve_ceremony(db, req, purpose)?;
    let Account { account } = serde_json::from_slice(&req.body)
        .map_err(|_| Failure::bad_request("invalid passkey account"))?;
    if !is_nostr_principal(&account) {
        return Err(Failure::bad_request("invalid passkey account"));
    }
    query(
        db,
        "DELETE FROM passkey_challenges WHERE expires_at <= ?1",
        &[json!(req.now)],
    )?;
    let challenge = random()?;
    if query(
        db,
        "INSERT INTO passkey_challenges
                  SELECT ?1, ?2, ?3, ?4, ?5 WHERE (SELECT count(*) FROM passkey_challenges WHERE purpose=?4) < 2048
                  RETURNING challenge",
        &[
            json!(challenge),
            json!(req.origin),
            json!(account),
            json!(purpose),
            json!(req.now + CEREMONY_SECONDS),
        ],
    )?
    .is_empty()
    {
        return Err(Failure::new(429, "passkey ceremony capacity reached"));
    }
    let public_key = if purpose == "register" {
        json!({
            "challenge":challenge, "rp":{"id":rp.id,"name":"Tix"},
            "user":{"id":base64url(&hex::decode(&account).map_err(|_| Failure::internal())?),"name":account,"displayName":account},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}],
            "authenticatorSelection":{"residentKey":"required","userVerification":"required"},
            "timeout":CEREMONY_SECONDS * 1000, "attestation":"none"
        })
    } else {
        json!({"challenge":challenge,"rpId":rp.id,"userVerification":"required","timeout":CEREMONY_SECONDS * 1000})
    };
    Ok(PasskeyResponse {
        body: json!({"challenge":challenge,"public_key":public_key}),
        cookie: None,
    })
}

fn finish(
    db: &dyn Db,
    req: &PasskeyRequest,
    rp: &RelyingParty,
    purpose: &str,
    admit: &impl Fn(&str) -> Result<(), Failure>,
) -> Result<PasskeyResponse, Failure> {
    let input: Finish = serde_json::from_slice(&req.body)
        .map_err(|_| Failure::bad_request("invalid passkey response"))?;
    if !is_nostr_principal(&input.account)
        || (purpose == "register" && req.signed_account.as_deref() != Some(&input.account))
    {
        return Err(Failure::forbidden());
    }
    admit(&input.account)?;
    if query(
        db,
        "DELETE FROM passkey_challenges
                  WHERE challenge=?1 AND origin=?2 AND account=?3 AND purpose=?4 AND expires_at>?5
                  RETURNING challenge",
        &[
            json!(input.challenge),
            json!(req.origin),
            json!(input.account),
            json!(purpose),
            json!(req.now),
        ],
    )?
    .is_empty()
    {
        return Err(Failure::forbidden());
    }
    let challenge = from_base64url(&input.challenge).map_err(|_| Failure::forbidden())?;
    if purpose == "register" {
        let capacity = query(
            db,
            "SELECT 1 WHERE (SELECT count(*) FROM passkey_credentials) < 16384
              AND (SELECT count(*) FROM passkey_credentials WHERE origin=?1 AND account=?2 AND credential<>'') < 16
              AND (SELECT count(*) FROM passkey_credentials WHERE account=?2) < 32",
            &[json!(req.origin), json!(input.account)],
        )?;
        if capacity.is_empty() {
            return Err(Failure::new(429, "passkey credential capacity reached"));
        }
        let response: RegistrationResponse =
            serde_json::from_value(input.credential).map_err(|_| Failure::forbidden())?;
        let user_handle = hex::decode(&input.account).map_err(|_| Failure::forbidden())?;
        let credential = rp
            .register(&response, &challenge, &user_handle)
            .map_err(|_| Failure::forbidden())?;
        let id = base64url(&credential.id);
        if query(
            db,
            "INSERT INTO passkey_credentials VALUES (?1,?2,?3,?4)
                      ON CONFLICT(id) DO NOTHING RETURNING id",
            &[
                json!(id),
                json!(req.origin),
                json!(input.account),
                json!(serde_json::to_string(&credential).map_err(|_| Failure::internal())?),
            ],
        )?
        .is_empty()
        {
            return Err(Failure::new(409, "passkey is already bound"));
        }
        return Ok(PasskeyResponse {
            body: json!({"account":input.account}),
            cookie: None,
        });
    }
    let response: AuthenticationResponse =
        serde_json::from_value(input.credential).map_err(|_| Failure::forbidden())?;
    let id = base64url(&from_base64url(&response.id).map_err(|_| Failure::forbidden())?);
    let rows = query(
        db,
        "SELECT credential FROM passkey_credentials WHERE id=?1 AND origin=?2 AND account=?3 AND credential<>''",
        &[json!(id), json!(req.origin), json!(input.account)],
    )?;
    let mut credential: Credential = serde_json::from_str(
        rows.first()
            .and_then(|row| row["credential"].as_str())
            .ok_or_else(Failure::forbidden)?,
    )
    .map_err(|_| Failure::internal())?;
    let assertion = rp
        .authenticate(&response, &challenge, &credential, Flow::Discoverable)
        .map_err(|_| Failure::forbidden())?;
    credential.update(&assertion);
    query(
        db,
        "UPDATE passkey_credentials SET credential=?1 WHERE id=?2",
        &[
            json!(serde_json::to_string(&credential).map_err(|_| Failure::internal())?),
            json!(id),
        ],
    )?;
    query(
        db,
        "DELETE FROM passkey_sessions WHERE expires_at<=?1",
        &[json!(req.now)],
    )?;
    let token = random()?;
    let expires_at = req.now + SESSION_SECONDS;
    let token_digest = digest(&token);
    if query(
        db,
        "INSERT INTO passkey_sessions SELECT ?1,?2,?3,?4
         WHERE (SELECT count(*) FROM passkey_sessions) < 32768
           AND (SELECT count(*) FROM passkey_sessions WHERE origin=?2 AND account=?3) < 32
         RETURNING token_digest",
        &[
            json!(token_digest),
            json!(req.origin),
            json!(input.account),
            json!(expires_at),
        ],
    )?
    .is_empty()
    {
        return Err(Failure::new(429, "passkey session capacity reached"));
    }
    query(
        db,
        "INSERT INTO passkey_session_credentials (token_digest,credential_id) VALUES (?1,?2)",
        &[json!(token_digest), json!(id)],
    )?;
    Ok(PasskeyResponse {
        body: json!({"account":input.account,"expires_at":expires_at}),
        cookie: Some(req.cookie(&token, SESSION_SECONDS)),
    })
}

pub(super) fn digest(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    account: String,
    credential_id: String,
}

fn inventory(
    db: &dyn Db,
    req: &PasskeyRequest,
    admit: &impl Fn(&str) -> Result<(), Failure>,
) -> Result<PasskeyResponse, Failure> {
    let input: Account = serde_json::from_slice(&req.body)
        .map_err(|_| Failure::bad_request("invalid passkey inventory request"))?;
    if !is_nostr_principal(&input.account)
        || req.signed_account.as_deref() != Some(input.account.as_str())
    {
        return Err(Failure::forbidden());
    }
    admit(&input.account)?;
    let rows = query(
        db,
        "SELECT id,credential FROM passkey_credentials
         WHERE origin=?1 AND account=?2 ORDER BY id LIMIT 32",
        &[json!(req.origin), json!(input.account)],
    )?;
    let credentials = rows
        .iter()
        .map(|row| {
            let document = row["credential"].as_str().ok_or_else(Failure::internal)?;
            let credential: Option<Credential> = if document.is_empty() {
                None
            } else {
                Some(serde_json::from_str(document).map_err(|_| Failure::internal())?)
            };
            Ok(json!({
                "credential_id": row["id"], "active": credential.is_some(),
                "backup_eligible": credential.as_ref().map(|item| item.backup_eligible),
                "backup_state": credential.as_ref().map(|item| item.backup_state),
            }))
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    Ok(PasskeyResponse {
        body: json!({"account":input.account,"credentials":credentials}),
        cookie: None,
    })
}

fn revoke(
    db: &dyn Db,
    req: &PasskeyRequest,
    admit: &impl Fn(&str) -> Result<(), Failure>,
) -> Result<PasskeyResponse, Failure> {
    let input: Revoke = serde_json::from_slice(&req.body)
        .map_err(|_| Failure::bad_request("invalid passkey revocation"))?;
    if !is_nostr_principal(&input.account)
        || req.signed_account.as_deref() != Some(input.account.as_str())
    {
        return Err(Failure::forbidden());
    }
    admit(&input.account)?;
    let id = from_base64url(&input.credential_id)
        .map(|bytes| base64url(&bytes))
        .map_err(|_| Failure::bad_request("invalid passkey credential ID"))?;
    if query(
        db,
        "UPDATE passkey_credentials SET credential=''
         WHERE id=?1 AND origin=?2 AND account=?3 AND credential<>'' RETURNING id",
        &[json!(id), json!(req.origin), json!(input.account)],
    )?
    .is_empty()
    {
        return Err(Failure::new(404, "passkey credential not found"));
    }
    query(
        db,
        "DELETE FROM passkey_sessions WHERE origin=?1 AND account=?2 AND NOT EXISTS (
            SELECT 1 FROM passkey_session_credentials source
            WHERE source.token_digest=passkey_sessions.token_digest AND source.credential_id<>?3
         )",
        &[json!(req.origin), json!(input.account), json!(id)],
    )?;
    Ok(PasskeyResponse {
        body: json!({"revoked":true}),
        cookie: None,
    })
}

/// Call inside a serialized transaction. Commit only successful operations.
pub fn dispatch_passkey(
    db: &dyn Db,
    req: &PasskeyRequest,
    admit: impl Fn(&str) -> Result<(), Failure>,
) -> Result<PasskeyResponse, Failure> {
    dispatch_passkey_with_deployment(db, req, None, admit)
}

pub fn dispatch_passkey_with_deployment(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: Option<&str>,
    admit: impl Fn(&str) -> Result<(), Failure>,
) -> Result<PasskeyResponse, Failure> {
    if req.body.len() > MAX_BODY_BYTES {
        return Err(Failure::new(413, "request body too large"));
    }
    let rp = rp(&req.origin)?;
    if req.route.starts_with("/listener-pairings/") {
        return crate::deployment::iam_pairings::control(
            db,
            req,
            cold.ok_or_else(Failure::forbidden)?,
        );
    }
    if req.route.starts_with("/conversations/") && req.route.contains("/attachment-delegations/") {
        return crate::deployment::iam_attachment_delegations::human_control(
            db,
            req,
            cold.ok_or_else(Failure::forbidden)?,
        );
    }
    if req.route.starts_with("/conversations/") && req.route.contains("/attachment-model/") {
        return crate::deployment::iam_attachment_models::control(
            db,
            req,
            cold.ok_or_else(Failure::forbidden)?,
        );
    }
    if req.route.starts_with("/conversations/") {
        return crate::deployment::iam_conversations::control(
            db,
            req,
            cold.ok_or_else(Failure::forbidden)?,
        );
    }
    if req.route.starts_with("/agent-sessions/") {
        return crate::deployment::iam_sessions::control(
            db,
            req,
            cold.ok_or_else(Failure::forbidden)?,
        );
    }
    match (req.method.as_str(), req.route.as_str()) {
        ("POST", "/register/begin") => begin(db, req, &rp, "register"),
        ("POST", "/login/begin") => begin(db, req, &rp, "login"),
        ("POST", "/register/finish") => finish(db, req, &rp, "register", &admit),
        ("POST", "/login/finish") => finish(db, req, &rp, "login", &admit),
        ("POST", "/revoke") => revoke(db, req, &admit),
        ("POST", "/inventory") => inventory(db, req, &admit),
        ("POST", "/logout") if req.body.is_empty() => {
            if let Some(token) = &req.session {
                query(
                    db,
                    "DELETE FROM passkey_sessions WHERE token_digest=?1 AND origin=?2",
                    &[json!(digest(token)), json!(req.origin)],
                )?;
            }
            Ok(PasskeyResponse {
                body: json!({"logged_out":true}),
                cookie: Some(req.cookie("", 0)),
            })
        }
        ("GET", "/session") if req.body.is_empty() => {
            let token = req.session.as_ref().ok_or_else(Failure::forbidden)?;
            let body = query(db, "SELECT account,expires_at FROM passkey_sessions WHERE token_digest=?1 AND origin=?2 AND expires_at>?3",
                &[json!(digest(token)),json!(req.origin),json!(req.now)])?.pop().ok_or_else(Failure::forbidden)?;
            admit(body["account"].as_str().ok_or_else(Failure::internal)?)?;
            Ok(PasskeyResponse { body, cookie: None })
        }
        _ => Err(Failure::new(404, "route not found")),
    }
}

#[cfg(test)]
mod agent_session_tests {
    use super::*;
    use crate::authority::rdf_validation_tests::Sqlite;

    #[test]
    fn listener_pairing_claim_requires_live_login() {
        let db = Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        db.0.execute_batch(crate::DEPLOYMENT_MIGRATION).unwrap();
        db.0.execute_batch(PASSKEY_MIGRATION).unwrap();
        let req = PasskeyRequest {
            method: "POST".into(),
            route: "/listener-pairings/claim".into(),
            body: br#"{"pairing":"pairing","code":"code"}"#.to_vec(),
            origin: "https://example.org".into(),
            now: 1,
            signed_account: None,
            session_authorization: None,
            session: None,
            client: None,
        };
        assert_eq!(
            dispatch_passkey_with_deployment(&db, &req, Some("cold"), |_| Ok(()))
                .err()
                .unwrap()
                .status,
            403
        );
    }

    #[test]
    fn agent_session_review_requires_live_login() {
        let db = Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        db.0.execute_batch(crate::DEPLOYMENT_MIGRATION).unwrap();
        db.0.execute_batch(PASSKEY_MIGRATION).unwrap();
        let request = PasskeyRequest {
            method: "POST".into(),
            route: "/agent-sessions/review".into(),
            body: b"{}".to_vec(),
            origin: "http://localhost".into(),
            now: 100,
            signed_account: None,
            session_authorization: None,
            session: None,
            client: None,
        };
        assert_eq!(
            dispatch_passkey(&db, &request, |_| Ok(()))
                .err()
                .unwrap()
                .status,
            403
        );
    }
}

use std::{
    io::{self, BufRead, IsTerminal, Read, Write},
    path::PathBuf,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{CliError, Credentials, Options, failure, input_error};

const FINISH: &str = "/v1/passkeys/register/finish";

#[derive(clap::Subcommand, Debug)]
pub(crate) enum Command {
    /// Review and authorize a registration from the site's browser handoff
    RegisterFinish {
        /// Public registration JSON downloaded from the browser
        file: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Handoff {
    account: String,
    challenge: String,
    credential: Credential,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Credential {
    id: String,
    raw_id: String,
    #[serde(rename = "type")]
    kind: String,
    response: AuthenticatorResponse,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticatorResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    origin: String,
    challenge: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    cross_origin: bool,
}

impl Handoff {
    fn validated(source: &str, origin: &str) -> Result<(Self, String), CliError> {
        let invalid = || input_error("invalid public passkey registration handoff");
        let handoff: Self = serde_json::from_str(source).map_err(|_| invalid())?;
        crate::nostr_public_key(&handoff.account).map_err(|_| invalid())?;
        let credential = &handoff.credential;
        if credential.kind != "public-key" || credential.id != credential.raw_id {
            return Err(invalid());
        }
        let id = URL_SAFE_NO_PAD
            .decode(&credential.raw_id)
            .map_err(|_| invalid())?;
        let data = URL_SAFE_NO_PAD
            .decode(&credential.response.client_data_json)
            .map_err(|_| invalid())?;
        let client: ClientData = serde_json::from_slice(&data).map_err(|_| invalid())?;
        if id.is_empty() || client.kind != "webauthn.create" || client.cross_origin {
            return Err(invalid());
        }
        if client.origin != origin {
            return Err(input_error(
                "browser handoff origin does not match --origin",
            ));
        }
        if handoff.challenge.is_empty() || handoff.challenge != client.challenge {
            return Err(input_error(
                "browser handoff challenge does not match client data",
            ));
        }
        Ok((handoff, hex::encode(Sha256::digest(id))))
    }
}

impl Command {
    pub(crate) fn run(
        &self,
        options: &Options,
        origin: Option<&str>,
        profile: Option<&str>,
    ) -> Result<(), CliError> {
        let (Some(origin), Some(profile)) = (origin, profile) else {
            return Err(input_error(
                "passkey registration requires explicit --origin and --profile",
            ));
        };
        if options.identity_file.is_some() || options.site.is_some() || crate::session::active() {
            return Err(input_error(
                "passkey registration requires an operator terminal and a local Nostr profile",
            ));
        }
        let (origin, url) = crate::canonical_origin(origin).map_err(input_error)?;
        let Self::RegisterFinish { file } = self;
        let source =
            crate::read_bounded_workflow_file(file, "passkey handoff").map_err(input_error)?;
        let (handoff, fingerprint) = Handoff::validated(&source, origin)?;

        let input = io::stdin();
        let mut output = io::stderr().lock();
        if !input.is_terminal() || !io::stderr().is_terminal() {
            return Err(input_error(
                "passkey registration confirmation requires an interactive terminal",
            ));
        }
        if crate::federation::Profile::load(profile)?.is_some() {
            return Err(input_error(
                "passkey registration requires a local Nostr profile",
            ));
        }
        let credentials = Credentials::from_env(Some(profile))?;
        if credentials.public_key().map_err(input_error)? != handoff.account {
            return Err(input_error(
                "local signer does not match the account in the browser handoff",
            ));
        }
        write!(output,
            "Origin: {origin}\nAccount: {}\nCredential fingerprint: {fingerprint}\nType yes to register this passkey: ",
            handoff.account,
        ).map_err(failure)?;
        output.flush().map_err(failure)?;
        let mut answer = String::new();
        input
            .lock()
            .take(8)
            .read_line(&mut answer)
            .map_err(failure)?;
        if answer.trim_end_matches(['\r', '\n']) != "yes" {
            return Err(input_error("passkey registration canceled"));
        }
        let url = url.join(FINISH).map_err(input_error)?;
        let body = source.as_bytes();
        let authorization = credentials.sign_nostr(&url, "POST", body)?;
        let response = crate::http_agent(&url, Duration::from_secs(30))
            .post(url.as_str())
            .header("Authorization", authorization.as_str())
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(failure)?;
        if !response.status().is_success() {
            return Err(failure(format!(
                "passkey registration failed (HTTP {})",
                response.status().as_u16()
            )));
        }
        writeln!(io::stdout().lock(), "Passkey registered.").map_err(failure)
    }
}

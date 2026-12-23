use std::io::{self, IsTerminal, Write};

use clap::Args;
use nostr::{FromBech32, PublicKey, ToBech32};

use crate::{CliError, Options, failure, input_error, keystore};

#[derive(Args, Debug)]
pub(crate) struct Signup {
    /// Require the local signer to match this npub or lowercase hexadecimal public key
    #[arg(long, value_name = "NPUB_OR_HEX")]
    public_key: Option<String>,
    /// Read an existing nsec or hexadecimal secret from redirected standard input
    #[arg(long)]
    import_stdin: bool,
}

impl Signup {
    pub(crate) fn run(&self, options: &Options, explicit_signer: bool) -> Result<(), CliError> {
        if options.identity_file.is_some() || options.site.is_some() {
            return Err(input_error(
                "signup requires a local signing profile without --identity-file or --site",
            ));
        }
        let profile = options
            .profile
            .as_deref()
            .filter(|_| explicit_signer)
            .ok_or_else(|| input_error("signup requires an explicit --profile"))?;
        keystore::profile_name(profile)?;
        if crate::federation::Profile::load(profile)?.is_some() {
            return Err(input_error("signup requires a local Nostr profile"));
        }
        if crate::init::has_env_credentials() {
            return Err(input_error(
                "signup requires an operator shell without environment credentials",
            ));
        }
        let expected = self
            .public_key
            .as_deref()
            .map(parse_public_key)
            .transpose()?;
        let input = io::stdin();
        if self.import_stdin && input.is_terminal() {
            return Err(input_error(
                "signup import requires redirected standard input",
            ));
        }
        let public_key = keystore::signup(
            profile,
            expected.as_deref(),
            self.import_stdin.then(|| input.lock()),
        )?;
        print(Some(profile), &public_key)
    }
}

fn parse_public_key(value: &str) -> Result<String, CliError> {
    let invalid = || input_error("expected an npub or canonical hexadecimal Nostr public key");
    let hex = if value.len() == 63 && value.starts_with("npub1") {
        PublicKey::from_bech32(value)
            .map_err(|_| invalid())?
            .to_hex()
    } else if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        value.to_owned()
    } else {
        return Err(invalid());
    };
    let bytes = hex::decode(&hex).map_err(|_| invalid())?;
    k256::schnorr::VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
    Ok(hex)
}

pub(crate) fn print(profile: Option<&str>, public_key: &str) -> Result<(), CliError> {
    let npub = PublicKey::from_hex(public_key)
        .map_err(input_error)?
        .to_bech32()
        .map_err(input_error)?;
    writeln!(
        io::stdout().lock(),
        "{}",
        serde_json::json!({
            "profile": profile,
            "public_key": public_key,
            "npub": npub,
        })
    )
    .map_err(failure)
}

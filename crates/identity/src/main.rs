#[cfg(not(target_arch = "wasm32"))]
fn main() {
    if let Err(error) = run() {
        eprintln!("tixology-sign: {error}");
        let expired = error.downcast_ref::<tixology_identity::evidence::Error>()
            == Some(&tixology_identity::evidence::Error::Validity);
        std::process::exit(if expired { 2 } else { 1 });
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {}

#[cfg(not(target_arch = "wasm32"))]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use std::{
        io::{self, Read},
        time::{SystemTime, UNIX_EPOCH},
    };
    use tixology_identity::{public_key, sign};
    use zeroize::Zeroizing;

    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [command, authority, envelope, now] = args.as_slice()
        && command == "verify-decision"
    {
        return verify_decision(authority, envelope, now.parse()?);
    }
    let secret = Zeroizing::new(
        std::env::var("TIXOLOGY_SECRET_KEY")
            .map_err(|_| "set TIXOLOGY_SECRET_KEY to the 32-byte hex Nostr secret key")?,
    );
    match args.as_slice() {
        [command] if command == "pubkey" => println!("{}", public_key(&secret)?),
        [command, method, url] if command == "sign" => {
            let mut body = Vec::new();
            io::stdin().read_to_end(&mut body)?;
            let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).map_err(|_| "could not generate a request nonce")?;
            println!(
                "{}",
                sign(&secret, url, method, &body, now, &hex::encode(nonce))?
            );
        }
        _ => return Err("usage: tixology-sign pubkey | sign METHOD URL < body | verify-decision AUTHORITY ENVELOPE UNIX_SECONDS".into()),
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_decision(
    authority: &str,
    envelope: &str,
    now: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs::File, io::Read};
    use tixology_identity::evidence::{Authority, MAX_ENVELOPE_BYTES, verify_decision};

    fn read_regular(path: &str, limit: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        if !std::fs::symlink_metadata(path)?.is_file() {
            return Err("expected a regular evidence file".into());
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err("evidence file exceeds size limit".into());
        }
        Ok(bytes)
    }

    let authority: Authority =
        serde_json::from_slice(&read_regular(authority, MAX_ENVELOPE_BYTES)?)?;
    let bytes = read_regular(envelope, MAX_ENVELOPE_BYTES)?;
    let decision = verify_decision(&bytes, &authority, now)?;
    let vote = decision.vote();
    println!(
        "{}",
        serde_json::json!({
            "signer": decision.signer(),
            "provider_version": decision.provider_version(),
            "decision": vote.decision,
            "issued_at": vote.issued_at,
            "expires_at": vote.expires_at,
            "receipt": vote.receipt,
        })
    );
    Ok(())
}

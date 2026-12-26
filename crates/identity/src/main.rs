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
    if let [command, publisher, origin, envelope] = args.as_slice()
        && command == "verify-registry-manifest"
    {
        use tixology_identity::evidence::{MAX_ENVELOPE_BYTES, registry};
        let evidence = registry::verify(
            &read_evidence(envelope, MAX_ENVELOPE_BYTES)?,
            publisher,
            origin,
        )?;
        println!(
            "{}",
            serde_json::json!({"manifest_digest": evidence.manifest_digest, "manifest": evidence.manifest})
        );
        return Ok(());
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
        [command] if matches!(command.as_str(), "sign-registry-manifest" | "sign-registry-checkpoint") => {
            use std::io::Write;
            use tixology_identity::evidence::{MAX_ENVELOPE_BYTES, registry};
            let mut body = Vec::new();
            io::stdin().take(MAX_ENVELOPE_BYTES as u64 + 1).read_to_end(&mut body)?;
            if body.len() > MAX_ENVELOPE_BYTES { return Err("registry evidence exceeds size limit".into()); }
            let signed = if command == "sign-registry-manifest" {
                registry::sign(&secret, serde_json::from_slice(&body)?)?
            } else {
                registry::checkpoint::sign(&secret, serde_json::from_slice(&body)?)?
            };
            let mut output = io::stdout().lock();
            output.write_all(&signed)?;
            output.write_all(b"\n")?;
        }
        [command] if matches!(command.as_str(), "sign-managed-event" | "sign-managed-checkpoint") => {
            use tixology_identity::managed_stream::{MAX_SIGNED_BYTES, sign_checkpoint, sign_event};
            let mut body = Vec::new();
            io::stdin().take(MAX_SIGNED_BYTES as u64 + 1).read_to_end(&mut body)?;
            if body.len() > MAX_SIGNED_BYTES {
                return Err("managed stream claim exceeds size limit".into());
            }
            let signed = if command == "sign-managed-event" {
                serde_json::to_string(&sign_event(&secret, serde_json::from_slice(&body)?)?)?
            } else {
                serde_json::to_string(&sign_checkpoint(&secret, serde_json::from_slice(&body)?)?)?
            };
            println!("{signed}");
        }
        [command] if command == "sign-prehash" => {
            use tixology_identity::sign_bip340_prehash;
            let mut body = String::new();
            io::stdin().read_to_string(&mut body)?;
            let raw = hex::decode(body.trim())?;
            let digest: [u8; 32] = raw
                .try_into()
                .map_err(|_| "sign-prehash expects a 32-byte lowercase hex digest on stdin")?;
            println!("{}", sign_bip340_prehash(&secret, &digest)?);
        }
        _ => return Err("usage: tixology-sign pubkey | sign METHOD URL < body | sign-prehash < digest_hex | sign-registry-manifest < manifest.json | sign-registry-checkpoint < checkpoint.json | verify-registry-manifest PUBLISHER ORIGIN ENVELOPE | sign-managed-event < event.json | sign-managed-checkpoint < checkpoint.json | verify-decision AUTHORITY ENVELOPE UNIX_SECONDS".into()),
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn read_evidence(path: &str, limit: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use std::{fs::File, io::Read};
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

#[cfg(not(target_arch = "wasm32"))]
fn verify_decision(
    authority: &str,
    envelope: &str,
    now: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    use tixology_identity::evidence::{Authority, MAX_ENVELOPE_BYTES, verify_decision};
    let authority: Authority =
        serde_json::from_slice(&read_evidence(authority, MAX_ENVELOPE_BYTES)?)?;
    let bytes = read_evidence(envelope, MAX_ENVELOPE_BYTES)?;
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

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    if let Err(error) = run() {
        eprintln!("tixology-sign: {error}");
        std::process::exit(1);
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
        _ => return Err("usage: tixology-sign pubkey | sign METHOD URL < body".into()),
    }
    Ok(())
}

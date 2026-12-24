use std::io;
use tixology_identity::managed_authority::{Request, sign_request};

fn main() {
    let actor: u8 = std::env::args().nth(1).unwrap().parse().unwrap();
    assert!((1..=4).contains(&actor), "fixture keys only");
    let request: Request = serde_json::from_reader(io::stdin().lock()).unwrap();
    let signed = sign_request(&format!("{actor:064x}"), request).unwrap();
    serde_json::to_writer(io::stdout().lock(), &signed).unwrap();
}

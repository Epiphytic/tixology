use std::io::{self, Read};

use clap::{Args, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{failure, input_error};

const LIMIT: u64 = 640 * 1024;
const BATCH: usize = 64;
const TARGET: &str = "https://commit-notice.tixology.invalid/v1";

#[derive(Args)]
pub(crate) struct CommitOrigin {
    mode: Mode,
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Session,
    Sign,
    Verify,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    scope: String,
    items: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    oid: String,
    #[serde(default)]
    proof: Option<String>,
}

fn hex(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len())
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn payload(scope: &str, oid: &str) -> Vec<u8> {
    format!("{scope}\n{oid}").into_bytes()
}

fn verify(scope: &str, item: &Item) -> Option<String> {
    let proof = item.proof.as_deref()?;
    // This synthetic request binds an immutable object. The timestamp is
    // deliberately fixed so local replay can verify the original statement.
    tixology_identity::verify(proof, TARGET, "POST", &payload(scope, &item.oid), 0)
        .ok()
        .filter(|result| result.valid_until == 60)
        .map(|result| result.principal)
}

impl CommitOrigin {
    pub(crate) fn run(&self) -> super::Output<()> {
        let mut raw = Vec::new();
        io::stdin()
            .lock()
            .take(LIMIT + 1)
            .read_to_end(&mut raw)
            .map_err(failure)?;
        if raw.len() as u64 > LIMIT {
            return Err(input_error("commit origin input exceeds its limit"));
        }
        let input: Input =
            serde_json::from_slice(&raw).map_err(|_| input_error("invalid commit origin input"))?;
        let valid = hex(&input.scope, &[64])
            && input.items.len() <= BATCH
            && input.items.iter().all(|item| hex(&item.oid, &[40, 64]));
        if !valid {
            return Err(input_error("invalid commit origin scope or object ID"));
        }
        let value = match self.mode {
            Mode::Session if input.items.is_empty() => {
                let secret = crate::keystore::memory_origin_key()?
                    .ok_or_else(|| input_error("no current logical session"))?;
                json!({"session": tixology_identity::public_key(&secret).map_err(input_error)?})
            }
            Mode::Sign
                if !input.items.is_empty()
                    && input.items.iter().all(|item| item.proof.is_none()) =>
            {
                let secret = crate::keystore::memory_origin_key()?
                    .ok_or_else(|| input_error("no current logical session"))?;
                let session = tixology_identity::public_key(&secret).map_err(input_error)?;
                let proofs = input
                    .items
                    .iter()
                    .map(|item| {
                        let (_, nonce) = crate::auth::signing_inputs()?;
                        tixology_identity::sign(
                            &secret,
                            TARGET,
                            "POST",
                            &payload(&input.scope, &item.oid),
                            0,
                            &nonce,
                        )
                        .map_err(input_error)
                    })
                    .collect::<super::Output<Vec<_>>>()?;
                json!({"session": session, "proofs": proofs})
            }
            Mode::Verify
                if !input.items.is_empty()
                    && input.items.iter().all(|item| item.proof.is_some()) =>
            {
                Value::from(
                    input
                        .items
                        .iter()
                        .map(|item| verify(&input.scope, item))
                        .collect::<Vec<_>>(),
                )
            }
            _ => return Err(input_error("invalid items for the commit origin operation")),
        };
        super::render::json(&mut io::stdout().lock(), &value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_binds_exact_commit_and_scope() {
        let key = format!("{:064x}", 1);
        let scope = "a".repeat(64);
        let oid = "b".repeat(40);
        let proof =
            tixology_identity::sign(&key, TARGET, "POST", &payload(&scope, &oid), 0, "fixture")
                .unwrap();
        let mut item = Item {
            oid,
            proof: Some(proof),
        };
        let handle = tixology_identity::public_key(&key).unwrap();
        assert_eq!(verify(&scope, &item).as_deref(), Some(handle.as_str()));
        assert_eq!(verify(&"c".repeat(64), &item), None);
        item.oid = "c".repeat(40);
        assert_eq!(verify(&scope, &item), None);
    }
}

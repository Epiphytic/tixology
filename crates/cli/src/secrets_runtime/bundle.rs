use super::*;
use nostr::{PublicKey, SecretKey, nips::nip44};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroize;

pub(super) const MAX_SECRET: usize = 32 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Bundle {
    Value { value: String },
    Env { env: BTreeMap<String, String> },
}

impl Bundle {
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::Value { value } => !value.is_empty(),
            Self::Env { env } => {
                !env.is_empty()
                    && env.iter().all(|(name, value)| {
                        !name.is_empty()
                            && name.bytes().enumerate().all(|(i, b)| {
                                b == b'_'
                                    || b.is_ascii_alphabetic()
                                    || (i > 0 && b.is_ascii_digit())
                            })
                            && !value.as_bytes().contains(&0)
                    })
            }
        }
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        match self {
            Self::Value { value } => value.zeroize(),
            Self::Env { env } => env.values_mut().for_each(Zeroize::zeroize),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    pub(super) binding: SecretBinding,
    pub(super) recipe_version: String,
    pub(super) expires_at: i64,
    pub(super) bundle: Bundle,
    #[serde(default, skip_serializing_if = "is_reusable")]
    pub(super) one_time: bool,
}

fn is_reusable(one_time: &bool) -> bool {
    !one_time
}

pub(super) fn seal(target: &Target<'_>, envelope: &Envelope) -> Output<String> {
    let mut plain = Zeroizing::new(vec![0_u8; MAX_SECRET]);
    let len = {
        let mut bounded = io::Cursor::new(plain.as_mut_slice());
        serde_json::to_writer(&mut bounded, envelope)
            .map_err(|_| failure("secret bundle exceeds the envelope limit"))?;
        bounded.position() as usize
    };
    let key =
        SecretKey::from_hex(target.native_secret()?).map_err(|_| failure("invalid custody key"))?;
    let recipient = PublicKey::from_hex(envelope.binding.recipient_key())
        .map_err(|_| failure("invalid secret recipient"))?;
    nip44::encrypt(&key, &recipient, &plain[..len], nip44::Version::V2)
        .map_err(|_| failure("could not encrypt secret bundle"))
}

pub(super) fn open(target: &Target<'_>, frame: &SecretFrame) -> Output<Envelope> {
    open_as(target, frame, &target.key, target.native_secret()?)
}

pub(super) fn open_as(
    target: &Target<'_>,
    frame: &SecretFrame,
    public_key: &str,
    secret: &str,
) -> Output<Envelope> {
    let SecretFrame::Delivery {
        binding,
        event,
        recipe_version,
    } = frame
    else {
        return Err(failure("expected a signed secret delivery"));
    };
    frame
        .verify(now()?)
        .map_err(|_| failure("invalid signed secret delivery"))?;
    if binding.deployment != target.deployment
        || binding.worker != target.key
        || binding.recipient_key() != public_key
    {
        return Err(failure(
            "secret delivery belongs to a different worker or deployment",
        ));
    }
    let key = SecretKey::from_hex(secret).map_err(|_| failure("invalid custody key"))?;
    let sender =
        PublicKey::from_hex(&binding.manager).map_err(|_| failure("invalid secret manager"))?;
    let plain = Zeroizing::new(
        nip44::decrypt_to_bytes(&key, &sender, event.content())
            .map_err(|_| failure("could not decrypt secret bundle"))?,
    );
    if plain.len() > MAX_SECRET {
        return Err(failure("secret bundle exceeds the envelope limit"));
    }
    let envelope: Envelope =
        serde_json::from_slice(&plain).map_err(|_| failure("invalid secret bundle"))?;
    if envelope.binding != *binding
        || envelope.recipe_version != *recipe_version
        || envelope.expires_at <= now()?
        || !envelope.bundle.valid()
    {
        return Err(failure("invalid or expired secret bundle"));
    }
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scoped_delivery_encrypts_to_the_short_lived_key() {
        let manager_key = "01".repeat(32);
        let worker_key = "02".repeat(32);
        let recipient_key = "03".repeat(32);
        let manager = Credentials::Nostr(Zeroizing::new(manager_key));
        let manager = Target::new("http://127.0.0.1:1", "p", &manager).unwrap();
        let binding = SecretBinding {
            deployment: manager.deployment.clone(),
            ticket: "ticket".into(),
            worker: tixology_identity::public_key(&worker_key).unwrap(),
            lease_generation: "a".repeat(64),
            reference: "fixture".into(),
            manager: manager.key.clone(),
            checkout_generation: "b".repeat(64),
            request_id: "request".into(),
            expires_at: now().unwrap() + 60,
            recipient: Some(tixology_identity::SecretRecipient {
                key: tixology_identity::public_key(&recipient_key).unwrap(),
                revision: 1,
                policy_digest: "c".repeat(64),
            }),
        };
        let envelope = Envelope {
            expires_at: binding.expires_at,
            binding,
            recipe_version: "v1".into(),
            one_time: false,
            bundle: Bundle::Value {
                value: "scoped-fixture-canary".into(),
            },
        };
        let text = seal(&manager, &envelope).unwrap();
        let sender = PublicKey::from_hex(&manager.key).unwrap();
        assert!(
            nip44::decrypt_to_bytes(
                &SecretKey::from_hex(&recipient_key).unwrap(),
                &sender,
                &text,
            )
            .is_ok()
        );
        assert!(
            nip44::decrypt_to_bytes(&SecretKey::from_hex(&worker_key).unwrap(), &sender, &text,)
                .is_err()
        );
    }

    #[test]
    fn decrypts_the_published_nip44_v2_vector() {
        // https://github.com/nostr-protocol/nips/blob/master/44.md#example-code
        let secret = SecretKey::from_hex(&format!("{:064x}", 1)).unwrap();
        let peer_secret = SecretKey::from_hex(&format!("{:064x}", 2)).unwrap();
        let peer = nostr::Keys::new(peer_secret).public_key();
        let ciphertext = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb";
        let plaintext = nip44::decrypt_to_bytes(&secret, &peer, ciphertext).unwrap();
        assert_eq!(plaintext, b"a");
    }

    #[test]
    fn delivery_encrypts_the_complete_bundle_and_rejects_a_mismatched_inner_binding() {
        let manager = Credentials::Nostr(Zeroizing::new("01".repeat(32)));
        let worker = Credentials::Nostr(Zeroizing::new("02".repeat(32)));
        let manager = Target::new("http://127.0.0.1:1", "p", &manager).unwrap();
        let worker = Target::new("http://127.0.0.1:1", "p", &worker).unwrap();
        let binding = SecretBinding {
            deployment: manager.deployment.clone(),
            ticket: "t".into(),
            worker: worker.key.clone(),
            lease_generation: "g1".into(),
            reference: "deploy".into(),
            manager: manager.key.clone(),
            checkout_generation: "c1".into(),
            request_id: "r1".into(),
            expires_at: now().unwrap() + 60,
            recipient: None,
        };
        let mut envelope = Envelope {
            binding: binding.clone(),
            recipe_version: "v1".into(),
            one_time: false,
            expires_at: binding.expires_at,
            bundle: Bundle::Env {
                env: [
                    ("KEY".into(), "canary-alfa".into()),
                    ("TOKEN".into(), "canary-beta".into()),
                ]
                .into(),
            },
        };
        let make = |envelope: &Envelope| {
            let ciphertext = seal(&manager, envelope).unwrap();
            let event = manager.sign(&binding, &ciphertext).unwrap();
            let frame = SecretFrame::Delivery {
                binding: binding.clone(),
                event,
                recipe_version: "v1".into(),
            };
            assert!(!serde_json::to_string(&frame).unwrap().contains("canary"));
            frame
        };
        let opened = open(&worker, &make(&envelope)).unwrap();
        let Bundle::Env { env } = &opened.bundle else {
            panic!("expected env bundle")
        };
        assert_eq!(env["KEY"], "canary-alfa");
        assert_eq!(env["TOKEN"], "canary-beta");
        envelope.binding.lease_generation = "g2".into();
        assert!(open(&worker, &make(&envelope)).is_err());
    }
}

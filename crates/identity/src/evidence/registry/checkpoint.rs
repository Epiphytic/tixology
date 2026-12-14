//! Original-publisher attestations for exact registry checkpoints.
use super::*;

const PREDICATE: &str = "https://tixology.dev/attestations/registry-checkpoint/v1";
const MAX_SQL_INTEGER: i64 = (1 << 53) - 1;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Active,
    Withdrawn,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub origin: String,
    pub publisher: String,
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub manifest_digest: String,
    pub kind: Kind,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub schema: u32,
    pub object: Object,
    pub sequence: i64,
    pub issued_at: i64,
    pub state: State,
}

impl Checkpoint {
    fn subject(&self) -> Result<Subject, Error> {
        let object = &self.object;
        if self.schema != 1
            || !(1..=MAX_SQL_INTEGER).contains(&self.sequence)
            || !(1..=MAX_SQL_INTEGER).contains(&self.issued_at)
            || !origin(&object.origin)
            || !publisher(&object.publisher)
            || !namespace(&object.namespace)
            || !object_name(&object.name)
            || !version(&object.version)
            || !digest(&object.manifest_digest)
        {
            return Err(Error::Manifest);
        }
        let mut canonical = serde_json::to_value(self).map_err(|_| Error::Manifest)?;
        canonical.sort_all_objects();
        Ok(Subject {
            name: format!(
                "{}/{}/{}@{}",
                object.origin, object.namespace, object.name, object.version
            ),
            digest: SubjectDigest {
                sha256: sha256(&serde_json::to_vec(&canonical).map_err(|_| Error::Manifest)?),
            },
        })
    }
}

pub fn verify(bytes: &[u8], expected: &Object) -> Result<(Checkpoint, String), Error> {
    let payload = open_payload(bytes, || {
        key(&expected.publisher).map_err(|_| super::super::Error::Signature)
    })
    .map_err(|_| Error::Envelope)?;
    let statement: Statement<Checkpoint> =
        serde_json::from_slice(&payload).map_err(|_| Error::Manifest)?;
    let checkpoint = statement.predicate;
    if statement.statement_type != STATEMENT_TYPE
        || statement.predicate_type != PREDICATE
        || statement.subject[0] != checkpoint.subject()?
    {
        return Err(Error::Manifest);
    }
    if checkpoint.object != *expected {
        return Err(Error::Scope);
    }
    let [subject] = statement.subject;
    Ok((checkpoint, subject.digest.sha256))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign(secret: &str, checkpoint: Checkpoint) -> Result<Vec<u8>, Error> {
    use super::super::{Zeroizing, seal_payload};
    let signer = crate::signing_key(secret).map_err(|_| Error::Signing)?;
    let subject = checkpoint.subject()?;
    if signer.verifying_key().to_bytes() != key(&checkpoint.object.publisher)?.to_bytes() {
        return Err(Error::Signing);
    }
    let statement = Statement {
        statement_type: STATEMENT_TYPE.into(),
        subject: [subject],
        predicate_type: PREDICATE.into(),
        predicate: checkpoint,
    };
    let payload = serde_json::to_vec(&statement).map_err(|_| Error::Manifest)?;
    let mut auxiliary = Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Signing)?;
    seal_payload(&payload, &signer, None, &auxiliary).map_err(|_| Error::Signing)
}

use std::fmt::Debug;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tixology_workflow::{
    managed_authority::{
        Admission, Authority, AuthorityError, AuthorityPolicy, Permission, Principal,
        RevocationSnapshot, Role, SignedGrant, SignedRequest,
    },
    managed_events::{Cursor, Envelope, RecordOutcome, ReplayError, ReplayWindow, Stream},
    managed_workflows::{
        Action, Catalog, Input, InputEvent, Instance, Role as WorkflowRole, Snapshot, Topic,
        demonstration_vectors,
    },
};

use crate::Result;

#[cfg(not(target_arch = "wasm32"))]
mod signing;
#[cfg(not(target_arch = "wasm32"))]
pub use signing::corpus;

const CAPACITY: usize = 8;
const ACCEPTED_AT: u64 = 100;
const RESTORED_AT: u64 = 101;

#[derive(Clone, Deserialize, Serialize)]
struct Command {
    envelope: Envelope,
    payload: Vec<u8>,
    request: SignedRequest,
    grant: SignedGrant,
}

#[derive(Deserialize, Serialize)]
struct Corpus {
    supervisor: String,
    worker: String,
    first: Command,
    revoked: Command,
    wrong_role: Command,
}

#[derive(Deserialize, Serialize)]
struct JournalRecord {
    envelope: Envelope,
    payload: Vec<u8>,
    accepted_at: u64,
}

#[derive(Deserialize, Serialize)]
struct Checkpoint {
    corpus: Corpus,
    journal: Vec<JournalRecord>,
    revocations: RevocationSnapshot,
    workflow: Snapshot,
    effects: Vec<Action>,
}

fn stream() -> Stream {
    Stream {
        scope: "qualification".into(),
        subject: "urn:tixology:managed:resource/qualification/service/cache".into(),
        generation: 7,
    }
}

fn checked<T, E: Debug>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|error| format!("{error:?}").into())
}

fn expect<T: Debug + PartialEq>(actual: T, expected: T) -> Result<()> {
    if actual != expected {
        return Err(format!("expected {expected:?}, observed {actual:?}").into());
    }
    Ok(())
}

impl Corpus {
    fn policy(&self) -> Result<AuthorityPolicy> {
        let principal = |key: &String, role| Principal {
            key: key.clone(),
            role,
            permissions: [Permission::Execute].into(),
        };
        checked(AuthorityPolicy::new(
            stream(),
            self.supervisor.clone(),
            vec![
                principal(&self.supervisor, Role::Supervisor),
                principal(&self.worker, Role::Worker),
            ],
        ))
    }
}

impl Command {
    fn admit(
        &self,
        authority: &mut Authority,
        now: u64,
    ) -> std::result::Result<RecordOutcome, AuthorityError> {
        authority.admit(
            Admission {
                permission: Permission::Execute,
                envelope: &self.envelope,
                payload: &self.payload,
                request: &self.request,
                chain: std::slice::from_ref(&self.grant),
            },
            now,
        )
    }

    fn input(&self, worker: &str) -> Result<Input> {
        let input: Input = serde_json::from_slice(&self.payload)?;
        match &input.event {
            InputEvent::Signal {
                topic: Topic::Failed,
                actor,
                role: WorkflowRole::Worker,
            } if actor == worker && actor == &self.envelope.actor => Ok(input),
            _ => Err("signed service input has an unexpected actor, role, or topic".into()),
        }
    }

    fn apply(
        &self,
        worker: &str,
        authority: &mut Authority,
        catalog: &Catalog,
        instance: &mut Instance,
        now: u64,
    ) -> Result<(RecordOutcome, Vec<Action>)> {
        let input = self.input(worker)?;
        let outcome = checked(self.admit(authority, now))?;
        let effects = match outcome {
            RecordOutcome::Recorded => instance.advance(catalog, &input)?,
            RecordOutcome::Duplicate => Vec::new(),
        };
        Ok((outcome, effects))
    }
}

pub fn checkpoint(input: &[u8]) -> Result<String> {
    let corpus: Corpus = serde_json::from_slice(input)?;
    let mut authority = checked(Authority::new(corpus.policy()?, CAPACITY))?;

    let mut wrong_generation = corpus.first.clone();
    wrong_generation.envelope.stream.generation += 1;
    wrong_generation.envelope.cursor.stream.generation += 1;
    expect(
        wrong_generation.admit(&mut authority, ACCEPTED_AT),
        Err(AuthorityError::Scope),
    )?;
    let mut wrong_scope = corpus.first.clone();
    wrong_scope.envelope.stream.scope = "other".into();
    wrong_scope.envelope.stream.subject =
        "urn:tixology:managed:resource/other/service/cache".into();
    wrong_scope.envelope.cursor.stream = wrong_scope.envelope.stream.clone();
    expect(
        wrong_scope.admit(&mut authority, ACCEPTED_AT),
        Err(AuthorityError::Scope),
    )?;
    let mut wrong_actor = corpus.first.clone();
    wrong_actor.envelope.actor = corpus.supervisor.clone();
    expect(
        wrong_actor.admit(&mut authority, ACCEPTED_AT),
        Err(AuthorityError::Policy),
    )?;
    let mut tampered = corpus.first.clone();
    tampered.payload.push(b' ');
    expect(
        tampered.admit(&mut authority, ACCEPTED_AT),
        Err(AuthorityError::Replay(ReplayError::Digest)),
    )?;

    let mut example = demonstration_vectors()?
        .into_iter()
        .find(|vector| vector.name == "service")
        .ok_or("missing service definition")?;
    let mut catalog = Catalog::default();
    let pin = catalog.register(example.definitions.remove(0))?;
    let mut instance = Instance::start(&catalog, pin, &example.workflow, &corpus.supervisor, 0)?;
    instance.advance(&catalog, &example.before_checkpoint[0])?;
    if corpus
        .wrong_role
        .apply(
            &corpus.worker,
            &mut authority,
            &catalog,
            &mut instance,
            ACCEPTED_AT,
        )
        .is_ok()
    {
        return Err("signed input with a forged workflow role was accepted".into());
    }
    let (record, effects) = corpus.first.apply(
        &corpus.worker,
        &mut authority,
        &catalog,
        &mut instance,
        ACCEPTED_AT,
    )?;
    expect(record, RecordOutcome::Recorded)?;
    expect(&effects, &vec![Action::Scheduled { due_at: 110 }])?;
    let journal = vec![JournalRecord {
        envelope: corpus.first.envelope.clone(),
        payload: corpus.first.payload.clone(),
        accepted_at: ACCEPTED_AT,
    }];
    checked(authority.revoke(checked(corpus.revoked.grant.grant.digest())?))?;

    Ok(serde_json::to_string(&Checkpoint {
        corpus,
        journal,
        revocations: authority.revocations().clone(),
        workflow: instance.snapshot(),
        effects,
    })?)
}

pub fn resume(input: &[u8]) -> Result<String> {
    let Checkpoint {
        corpus,
        journal,
        revocations,
        workflow,
        effects,
    } = serde_json::from_slice(input)?;
    let mut replay = checked(ReplayWindow::new(stream(), CAPACITY))?;
    for record in &journal {
        expect(
            checked(replay.record(&record.envelope, &record.payload, record.accepted_at))?,
            RecordOutcome::Recorded,
        )?;
    }
    let mut authority = checked(Authority::from_replay(
        corpus.policy()?,
        replay,
        revocations,
    ))?;
    let mut catalog = Catalog::default();
    let mut example = demonstration_vectors()?
        .into_iter()
        .find(|vector| vector.name == "service")
        .ok_or("missing service definition")?;
    catalog.register(example.definitions.remove(0))?;
    let mut instance = Instance::restore(&catalog, workflow.clone())?;

    let (outcome, duplicate_effects) = corpus.first.apply(
        &corpus.worker,
        &mut authority,
        &catalog,
        &mut instance,
        RESTORED_AT,
    )?;
    expect(
        (outcome, duplicate_effects),
        (RecordOutcome::Duplicate, Vec::new()),
    )?;
    corpus.revoked.input(&corpus.worker)?;
    expect(
        corpus.revoked.admit(&mut authority, RESTORED_AT),
        Err(AuthorityError::Revoked),
    )?;
    expect(instance.snapshot(), workflow)?;
    let cursor = Cursor {
        stream: stream(),
        sequence: 0,
    };
    let records = checked(authority.replay().replay(&cursor, CAPACITY))?;
    expect(records.len(), 1)?;
    Ok(serde_json::to_string(&json!({
        "state": instance.state(),
        "effects": effects,
        "accepted": records.len(),
        "duplicate": "duplicate",
        "fresh_after_revocation": "revoked",
        "rejected_before_checkpoint": ["scope", "generation", "actor", "payload", "role"]
    }))?)
}

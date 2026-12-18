use std::collections::{BTreeMap, BTreeSet};

use tixology_agent_host::{AgentStatus, DesiredState, LedgerStatus, Liveness, ObservedState};
use tixology_identity::managed_authority::valid_principal;
use tixology_workflow::{
    managed_authority::{
        Admission, Authority, AuthorityPolicy, Permission, Principal, RevocationSnapshot, Role,
    },
    managed_events::{EnvelopeKind, ReplayWindow, digest},
};

use crate::{
    ActionPin, Approval, Authorization, Dispatch, Effect, Error, Event, EventKind, Live, Policy,
    Proof, Result,
};

pub(crate) const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_APPROVAL_MS: u64 = 60_000;
const MAX_MEMBERS: usize = 64;
const MAX_ACTIONS: usize = 32;

impl Policy {
    pub(crate) fn validate(&self) -> Result<()> {
        if !token(&self.stream.scope)
            || !token(&self.host)
            || !token(&self.supervisor_agent)
            || self.supervisor_generation == 0
            || !valid_principal(&self.supervisor)
            || self.authority_root == self.supervisor
            || self.approvers.contains(&self.supervisor)
            || self.approvers.contains(&self.authority_root)
            || self.member_keys().len() > MAX_MEMBERS
            || self.actions.len() > MAX_ACTIONS
            || self
                .actions
                .iter()
                .any(|(name, pin)| !identifier(name) || !pin.valid(self))
            || !(250..=60_000).contains(&self.reconcile_ms)
        {
            return Err(Error::Invalid);
        }
        self.authority().map(|_| ()).map_err(|_| Error::Invalid)
    }

    fn member_keys(&self) -> BTreeSet<&String> {
        self.publishers
            .iter()
            .chain(&self.instruction_senders)
            .chain(&self.approvers)
            .collect()
    }

    fn authority(&self) -> Result<AuthorityPolicy> {
        let mut members = BTreeMap::<String, BTreeSet<Permission>>::new();
        for publisher in self.publishers.iter().chain(&self.instruction_senders) {
            members
                .entry(publisher.clone())
                .or_default()
                .insert(Permission::Message);
        }
        for approver in &self.approvers {
            members.entry(approver.clone()).or_default().extend([
                Permission::Lifecycle,
                Permission::Execute,
                Permission::Delegate,
                Permission::Message,
            ]);
        }
        let root_permissions: BTreeSet<_> = members.values().flatten().cloned().collect();
        members.insert(self.authority_root.clone(), root_permissions);
        let members = members
            .into_iter()
            .map(|(key, permissions)| Principal {
                role: if key == self.authority_root {
                    Role::Supervisor
                } else {
                    Role::Worker
                },
                key,
                permissions,
            })
            .collect();
        AuthorityPolicy::new(self.stream.clone(), self.authority_root.clone(), members)
            .map_err(|_| Error::Denied)
    }

    fn authorize(
        &self,
        permission: Permission,
        id: &str,
        payload: &[u8],
        proof: &Proof,
        revocations: &RevocationSnapshot,
        now: u64,
    ) -> Result<()> {
        let envelope = &proof.envelope;
        if envelope.stream != self.stream
            || envelope.sequence != 1
            || envelope.kind != EnvelopeKind::Command
            || envelope.correlation != id
            || envelope.operation_key != id
            || proof.chain.len() != 1
        {
            return Err(Error::Denied);
        }
        // Verify one ingress request, while the durable journal independently
        // fences the operation key across all such request windows.
        let replay = ReplayWindow::new(self.stream.clone(), 1).map_err(|_| Error::Denied)?;
        let mut authority = Authority::from_replay(self.authority()?, replay, revocations.clone())
            .map_err(|_| Error::Denied)?;
        authority
            .admit(
                Admission {
                    permission,
                    envelope,
                    payload,
                    request: &proof.request,
                    chain: &proof.chain,
                },
                now,
            )
            .map_err(|_| Error::Denied)?;
        Ok(())
    }

    pub(crate) fn authorize_event(
        &self,
        event: &Event,
        proof: &Proof,
        revocations: &RevocationSnapshot,
        now: u64,
    ) -> Result<()> {
        let senders = if event.kind == EventKind::UserInstruction {
            &self.instruction_senders
        } else {
            &self.publishers
        };
        if !event.valid() || !senders.contains(&proof.envelope.actor) {
            return Err(Error::Denied);
        }
        self.authorize(
            Permission::Message,
            &event.id,
            &event.payload()?,
            proof,
            revocations,
            now,
        )
    }

    pub(crate) fn authorize_approval(
        &self,
        event: &Event,
        publisher: &str,
        deadline: u64,
        approval: &Approval,
        auth: &Authorization,
        live: Live<'_>,
    ) -> Result<&ActionPin> {
        let pin = self.actions.get(&approval.action).ok_or(Error::Denied)?;
        let proof = &auth.approval;
        if !self.independent(&proof.envelope.actor, publisher, pin)
            || approval.event != event.id
            || approval.event_digest != event.decision_digest(publisher)?
            || approval.policy_digest != self.digest()?
            || pin.trigger != event.kind
            || pin.task != event.task
            || approval.expires_at != proof.envelope.expires_at
            || approval.expires_at > deadline
            || approval.expires_at.saturating_sub(live.now) > MAX_APPROVAL_MS
            || approval.agent_generation == 0
            || approval.desired_revision == 0
        {
            return Err(Error::Denied);
        }
        self.authorize(
            pin.effect.permission(),
            &event.id,
            &approval.payload()?,
            proof,
            live.revocations,
            live.now,
        )?;
        match (pin.effect, &auth.delegation) {
            (Effect::Restart, Some(proof))
                if self.independent(&proof.envelope.actor, publisher, pin)
                    && proof.envelope.expires_at == approval.expires_at =>
            {
                self.authorize(
                    Permission::Delegate,
                    &event.id,
                    &approval.delegation_payload(pin)?,
                    proof,
                    live.revocations,
                    live.now,
                )?;
            }
            (Effect::Restart, _) | (_, Some(_)) => return Err(Error::Denied),
            (_, None) => {}
        }
        Ok(pin)
    }

    fn independent(&self, signer: &str, publisher: &str, pin: &ActionPin) -> bool {
        self.approvers.contains(signer)
            && signer != publisher
            && signer != self.supervisor
            && signer != pin.target
    }

    pub(crate) fn live_ledger(&self, live: Live<'_>) -> Result<Option<LedgerStatus>> {
        let ledger = live.ledger.status(live.now).map_err(|_| Error::Clock)?;
        if ledger.project != self.stream.scope || ledger.host != self.host {
            return Err(Error::Denied);
        }
        Ok(ledger
            .agents
            .iter()
            .any(|agent| {
                agent.agent == self.supervisor_agent
                    && agent.generation == self.supervisor_generation
                    && agent.desired == DesiredState::Active
                    && agent.liveness == Liveness::Fresh
                    && (agent.assignment.is_none() || agent.lease_live)
                    && agent.observed.as_ref().is_some_and(|report| {
                        report.acked_revision == agent.desired_revision
                            && matches!(
                                report.state,
                                ObservedState::Ready
                                    | ObservedState::Working
                                    | ObservedState::Waiting
                                    | ObservedState::Sleeping
                            )
                    })
            })
            .then_some(ledger))
    }

    pub(crate) fn dispatch(&self, pin: &ActionPin, approval: &Approval) -> Result<Dispatch> {
        let identity =
            serde_json::to_vec(&("tix-supervisor-operation-v1", &self.stream, &approval.event))
                .map_err(|_| Error::Invalid)?;
        let payload = serde_json::json!({ "choice": pin.choice }).to_string();
        Ok(Dispatch {
            project: self.stream.scope.clone(),
            task: pin.task.clone(),
            grant: pin.grant.clone(),
            issuer: self.supervisor.clone(),
            target: pin.target.clone(),
            audience: pin.audience.clone(),
            command: pin.command.clone(),
            generation: pin.generation.clone(),
            operation: hex::encode(digest(&identity)),
            expires_at: approval.expires_at,
            digest: hex::encode(digest(payload.as_bytes())),
            payload,
        })
    }
}

impl Effect {
    fn permission(self) -> Permission {
        match self {
            Self::Start | Self::Restart => Permission::Lifecycle,
            Self::Command => Permission::Execute,
            Self::Delegate => Permission::Delegate,
            Self::Escalate => Permission::Message,
        }
    }
}

impl ActionPin {
    fn valid(&self, policy: &Policy) -> bool {
        token(&self.agent)
            && self.agent != policy.supervisor_agent
            && reference(&self.task)
            && identifier(&self.grant)
            && identifier(&self.audience)
            && identifier(&self.command)
            && identifier(&self.choice)
            && valid_principal(&self.target)
            && self.target != policy.supervisor
            && self.target != policy.authority_root
            && hex_id(&self.generation)
    }

    pub(crate) fn matches(&self, ledger: &LedgerStatus, approval: &Approval) -> bool {
        ledger
            .agents
            .iter()
            .any(|agent| self.target_matches(agent, approval))
    }

    fn target_matches(&self, agent: &AgentStatus, approval: &Approval) -> bool {
        agent.agent == self.agent
            && agent.generation == approval.agent_generation
            && agent.desired_revision == approval.desired_revision
            && (agent.desired == DesiredState::Active
                || (self.effect == Effect::Restart && agent.desired == DesiredState::Recovering))
            && agent
                .assignment
                .as_ref()
                .is_none_or(|assignment| assignment.task == self.task)
    }
}

impl Event {
    pub(crate) fn valid(&self) -> bool {
        reference(&self.id) && reference(&self.task) && reference(&self.reference)
    }
}

fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn token(value: &str) -> bool {
    value.len() <= 64 && reference(value)
}

fn reference(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn hex_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'f' | b'0'..=b'9'))
}

use std::{fs::File, io::Read, path::Path};

use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use tixology_agent_journal::{inspect_journal, ops::MessageId};
use tixology_agent_services::Callback;
use tixology_agent_supervisor::{BrokerError, Dispatch};
use tixology_workflow::managed_events::{CommandResult, digest};

use crate::local::{OPERATOR, actor, command};

use super::Service;

pub const EVIDENCE: &str = "operator-evidence.json";
const MAX_EVIDENCE: u64 = 8 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorEvidence {
    pub callback: Callback,
    pub message: MessageId,
}

impl OperatorEvidence {
    pub fn verified_at(root: &Path, dispatch: &Dispatch) -> Result<u64, BrokerError> {
        if dispatch.target != actor(OPERATOR) {
            return Err(BrokerError::Rejected);
        }
        let mut bytes = Vec::new();
        File::open(root.join(EVIDENCE))
            .map_err(|_| BrokerError::NotFound)?
            .take(MAX_EVIDENCE + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| BrokerError::Rejected)?;
        if bytes.len() as u64 > MAX_EVIDENCE {
            return Err(BrokerError::Rejected);
        }
        let evidence: Self = serde_json::from_slice(&bytes).map_err(|_| BrokerError::Rejected)?;
        let service = Service::intervention(dispatch);
        let payload = service
            .registry
            .payload(&service.intent)
            .map_err(|_| BrokerError::Rejected)?;
        let expected = command(&service.stream, service.requestor, service.id, &payload);
        let claim = &evidence.callback.claim;
        let authorization = &evidence.callback.authorization;
        if claim.command != expected
            || claim.result != CommandResult::Succeeded
            || claim.receipt.actor != dispatch.target
            || authorization.request
                != claim
                    .request(&dispatch.target)
                    .map_err(|_| BrokerError::Rejected)?
            || authorization.verify().is_err()
        {
            return Err(BrokerError::Rejected);
        }
        let path = root.join(service.id);
        inspect_journal(&path, service.id, 1, 4).map_err(|_| BrokerError::Rejected)?;

        // The public journal API validates the database. Its terminal view
        // does not export the committed callback digest, so the fixture
        // checks that exact evidence in a read-only query.
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| BrokerError::Rejected)?;
        let callback = serde_json::to_vec(&evidence.callback).map_err(|_| BrokerError::Rejected)?;
        let command = serde_json::to_vec(&claim.command).map_err(|_| BrokerError::Rejected)?;
        let receipt = serde_json::to_vec(&claim.receipt).map_err(|_| BrokerError::Rejected)?;
        let accepted_at = conn
            .query_row(
                "SELECT receipt.accepted_at
             FROM ops_outbox o
             JOIN ops_receipts r USING(command_sequence)
             JOIN ops_records receipt ON receipt.sequence=r.receipt_sequence
             JOIN ops_records command ON command.sequence=r.command_sequence
             JOIN ops_commands c ON c.sequence=command.sequence
             JOIN ops_effect_evidence e ON e.command_sequence=c.sequence AND e.attempt=c.attempt
             WHERE o.id=?1 AND o.state='acknowledged' AND c.state='terminal' AND c.attempt=?2
               AND r.result='succeeded' AND e.verdict='terminal' AND e.digest=?3
               AND command.envelope=?4 AND receipt.envelope=?5",
                params![
                    &evidence.message[..],
                    claim.attempt,
                    &digest(&callback)[..],
                    command,
                    receipt
                ],
                |row| row.get::<_, i64>(0),
            )
            .map_err(|_| BrokerError::Rejected)?;
        let accepted_at = u64::try_from(accepted_at).map_err(|_| BrokerError::Rejected)?;
        if !(1..dispatch.expires_at).contains(&accepted_at) {
            return Err(BrokerError::Rejected);
        }
        Ok(accepted_at)
    }
}

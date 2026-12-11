use super::super::resume::ReviewHold;

#[derive(Clone, Copy)]
pub(super) struct Stage {
    pub(super) segment: &'static str,
    pub(super) trigger: &'static str,
    pub(super) table: &'static str,
    pub(super) role: &'static str,
    pub(super) claim: &'static str,
    pub(super) active: &'static str,
    pub(super) pending: &'static str,
    pub(super) confirmed: &'static str,
    pub(super) unconfirmed: &'static str,
    pub(super) ready: &'static str,
    pub(super) request: &'static str,
    pub(super) ack: &'static str,
    pub(super) expire: &'static str,
    pub(super) force: &'static str,
    pub(super) resume_confirmed: &'static str,
    pub(super) resume_unconfirmed: &'static str,
    pub(super) hold: ReviewHold,
}

pub(super) const STAGES: [Stage; 2] = [
    Stage {
        segment: "ontology",
        trigger: "workflow_working_review_hold_guard",
        table: "workflow_working_review_hold_proofs",
        role: "https://tixology.dev/workflows/reviewed-build#ontology-reviewer",
        claim: "https://tixology.dev/workflows/reviewed-build#claim-ontology-review-transition",
        active: "https://tixology.dev/workflows/reviewed-build#ontology-in-review",
        pending: "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-requested",
        confirmed: "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-confirmed",
        unconfirmed: "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-unconfirmed",
        ready: "https://tixology.dev/workflows/reviewed-build#ontology-ready",
        request: "ontology-in-review-hold-request",
        ack: "ontology-in-review-hold-acknowledge",
        expire: "ontology-in-review-hold-expire",
        force: "ontology-in-review-hold-force",
        resume_confirmed: "ontology-in-review-hold-resume-confirmed",
        resume_unconfirmed: "ontology-in-review-hold-resume-unconfirmed",
        hold: ReviewHold::Ontology,
    },
    Stage {
        segment: "technical",
        trigger: "workflow_working_technical_review_hold_guard",
        table: "workflow_working_technical_review_hold_proofs",
        role: "https://tixology.dev/workflows/reviewed-build#technical-reviewer",
        claim: "https://tixology.dev/workflows/reviewed-build#claim-technical-review-transition",
        active: "https://tixology.dev/workflows/reviewed-build#technical-in-review",
        pending: "https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-requested",
        confirmed: "https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-confirmed",
        unconfirmed: "https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-unconfirmed",
        ready: "https://tixology.dev/workflows/reviewed-build#technical-review-ready",
        request: "technical-in-review-hold-request",
        ack: "technical-in-review-hold-acknowledge",
        expire: "technical-in-review-hold-expire",
        force: "technical-in-review-hold-force",
        resume_confirmed: "technical-in-review-hold-resume-confirmed",
        resume_unconfirmed: "technical-in-review-hold-resume-unconfirmed",
        hold: ReviewHold::Technical,
    },
];

impl Stage {
    pub(super) fn technical(self) -> bool {
        matches!(self.hold, ReviewHold::Technical)
    }

    pub(super) fn action(self, transition: &str) -> Option<&'static str> {
        [
            (self.request, "request"),
            (self.ack, "ack"),
            (self.expire, "expire"),
            (self.force, "force"),
            (self.resume_confirmed, "resume"),
            (self.resume_unconfirmed, "resume"),
        ]
        .into_iter()
        .find_map(|(name, action)| (name == transition).then_some(action))
    }

    pub(super) fn selector_event(self, transition: &str) -> Option<&'static str> {
        Some(match self.action(transition)? {
            "request" => "request-role-hold",
            "ack" => "acknowledge-role-hold",
            "expire" => "expire-role-hold",
            "force" => "force-role-hold",
            "resume" => "resume-role-hold",
            _ => return None,
        })
    }

    pub(super) fn ontology_filter(self) -> &'static str {
        if self.technical() {
            "AND proof.ontology_event_id = ?6"
        } else {
            "AND ?6 IS NULL"
        }
    }

    pub(super) fn approval_fields(self) -> &'static str {
        if !self.technical() {
            return "";
        }
        ", ontology.actor AS ontology_actor, ontology.authority_lineage AS ontology_lineage,
         approval.event_id AS ontology_event_id,
         approval.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
             WHERE task_id = claim.task_id AND artifact_event_id = claim.artifact_event_id
               AND transition = approval.transition) AS ontology_is_current"
    }

    pub(super) fn approval_join(self) -> &'static str {
        if !self.technical() {
            return "";
        }
        "JOIN workflow_working_role_events approval ON approval.task_id = claim.task_id
            AND approval.digest = claim.digest AND approval.work_revision = claim.work_revision
            AND approval.artifact_event_id = claim.artifact_event_id
            AND approval.transition = 'https://tixology.dev/workflows/reviewed-build#approve-ontology-transition'
            AND approval.sequence = (SELECT MAX(sequence) FROM workflow_working_role_events
                WHERE task_id = claim.task_id AND artifact_event_id = claim.artifact_event_id
                  AND transition = approval.transition AND sequence < claim.sequence)
            AND (proof.action IS NULL OR proof.ontology_event_id = approval.event_id)
         JOIN workflow_working_reviews ontology ON ontology.task_id = approval.task_id
            AND ontology.event_id = approval.event_id AND ontology.artifact_event_id = approval.artifact_event_id
            AND ontology.work_revision = approval.work_revision AND ontology.disposition = 'approve'"
    }
}

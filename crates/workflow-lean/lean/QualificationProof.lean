import Approval
import Generated

namespace Tixology.Workflow.Approval.Qualification

set_option maxRecDepth 8192
set_option maxHeartbeats 1200000

theorem packageCertified : check Generated.package = true := by decide

theorem readyRequiresRecordedApproval {decision : Option Decision}
    (path : Route Generated.package (build "ready-to-push") decision) :
    ∃ approval, decision = some approval :=
  requiredStateHasDecision packageCertified path (by decide)

theorem integrationRequiresCurrentApproval {edge : Transition} {recorded : Option Decision}
    {current : WorkIdentity} {active : Request}
    (path : Route Generated.package edge.fromState recorded)
    (belongs : edge ∈ Generated.package.transitions)
    (uses : usesApproval edge = true)
    (accepted : usableApproval current active recorded = true) :
    ∃ approval, recorded = some approval ∧ approval.request = active ∧
      approval.request.work = current ∧ approval.authorityAtDecision = true ∧
      approval.approver ∉ requestActors active := by
  have destination : mustCarry Generated.package edge.fromState = true := by
    simp [mustCarry, List.any_eq_true]
    exact Or.inr ⟨edge, belongs, rfl, uses⟩
  obtain ⟨approval, recordedEq⟩ := requiredStateHasDecision packageCertified path destination
  have matched : approvalMatches current active approval = true := by
    simpa [recordedEq, usableApproval] using accepted
  exact ⟨approval, recordedEq, matchedApproval matched⟩

theorem supersededApprovalCannotAuthorize {current : WorkIdentity} {active : Request}
    {approval : Decision} (stale : approval.request.work ≠ current) :
    usableApproval current active (some approval) = false :=
  staleWorkRejected stale

#print axioms packageCertified
#print axioms readyRequiresRecordedApproval
#print axioms integrationRequiresCurrentApproval
#print axioms supersededApprovalCannotAuthorize

end Tixology.Workflow.Approval.Qualification

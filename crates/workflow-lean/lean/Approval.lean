import Workflow

namespace Tixology.Workflow.Approval

def build (name : String) : String :=
  "https://tixology.dev/workflows/reviewed-build#" ++ name

private def ready := build "ready-to-push"
private def waiting := build "waiting-for-approval"
private def requestReady := build "approval-request-ready"

private def signedAction (edge : Transition) (source role event target : String)
    (evidence : List String) : Bool :=
  edge.eventKind == .signed && edge.fromState == build source && edge.role == build role &&
    edge.event == build event && edge.nextState == build target &&
    [Guard.currentRevision, .independentReviewer, .freshEvent].all edge.requireTrue.contains &&
    evidence.all edge.evidence.contains

inductive Effect where
  | preserve
  | clear
  | request
  | approve
  deriving BEq, DecidableEq

def classify (edge : Transition) : Option Effect :=
  if edge.requireTrue.contains .approvalGateEnabled ||
      edge.requireFalse.contains .approvalGateEnabled then none
  else if edge.nextState == waiting && edge.operation != some "requestTaskAuthorization" then none
  else match edge.operation with
  | some "requestTaskAuthorization" =>
    if signedAction edge "approval-request-ready" "phase-reviewer" "request-approval"
      "waiting-for-approval" ["taskAuthorizationRequest"] then some .request else none
  | some "approveTaskAuthorization" =>
    if signedAction edge "waiting-for-approval" "approver" "approve-task" "ready-to-push"
      ["taskAuthorizationDecision", "approvedTaskAuthorization"] then some .approve else none
  | some "rejectTaskAuthorization" =>
    if signedAction edge "waiting-for-approval" "approver" "reject-task"
      "rework-enrollment" ["taskAuthorizationDecision"] then some .clear else none
  | some "recordTaskIntegration" =>
    if edge.eventKind == .signed && edge.requireTrue.contains .integrationAuthorized &&
        edge.evidence.contains "verifiedTaskSingleParentIntegration" then some .preserve else none
  | some "enrollWorktree" | some "startBuildExecution" | some "submitArtifact"
  | some "requestReviewChanges" | some "enrollRework" | some "invalidateIntegrationHead" =>
    some .clear
  | some "reviewPhaseDependencies" | some "dispatchCommittedArtifact" | some "reviewOntology"
  | some "reviewTechnical" | some "requestBuilderHold" | some "acknowledgeBuilderHold"
  | some "resumeBuilderHold" | some "closeout" | none =>
    if edge.eventKind == .automatic && edge.nextState == ready then none else some .preserve
  | _ => none

def usesApproval (edge : Transition) : Bool :=
  edge.operation == some "recordTaskIntegration" || edge.requireTrue.contains .integrationAuthorized

def mustCarry (package : Package) (state : String) : Bool :=
  state == ready ||
  package.transitions.any (fun edge => edge.fromState == state && usesApproval edge)

private def addStage (seen : List String) (stage : String) : List String :=
  if seen.contains stage then seen else stage :: seen

private def expand (package : Package) (seen : List String) : List String :=
  package.transitions.foldl (fun acc edge =>
    match classify edge with
    | some .clear | some .request => addStage acc edge.nextState
    | some .preserve =>
      if acc.contains edge.fromState then addStage acc edge.nextState else acc
    | _ => acc) seen

private def expandUntil (package : Package) : Nat → List String → List String
  | 0, seen => seen
  | steps + 1, seen =>
    let next := expand package seen
    if next.length == seen.length then seen else expandUntil package steps next

def possiblyUnapproved (package : Package) : List String :=
  expandUntil package package.states.length [package.initial]

private def allowedEdge (bad : List String) (edge : Transition) : Bool :=
  match classify edge with
  | some .clear | some .request => bad.contains edge.nextState
  | some .preserve => !bad.contains edge.fromState || bad.contains edge.nextState
  | some .approve => true
  | none => false

def certificate (package : Package) (bad : List String) : Bool :=
  bad.contains package.initial &&
    package.transitions.all (allowedEdge bad) &&
    bad.all (fun state => !mustCarry package state)

def check (package : Package) : Bool :=
  package.id == "https://tixology.dev/workflows/predetermined-tree-lifecycle-preview" &&
    package.initial == build "design-scoped" && package.states.contains requestReady &&
    (package.transitions.filter (fun edge => classify edge == some .request)).length == 1 &&
    (package.transitions.filter (fun edge => classify edge == some .approve)).length == 1 &&
    package.transitions.any usesApproval &&
    certificate package (possiblyUnapproved package)

end Tixology.Workflow.Approval

namespace Tixology.Workflow.Approval

/-- The epoch changes when work is replaced, including reuse of the same
artifact and revision. Head is the candidate head observed for integration. -/
structure WorkIdentity where
  task : String
  packageDigest : String
  artifact : String
  revision : Nat
  epoch : Nat
  head : String
  deriving DecidableEq, Repr

structure Participants where
  issuer : String
  builder : String
  ontologyReviewer : String
  technicalReviewer : String
  deriving DecidableEq, Repr

structure Request where
  eventId : String
  technicalReviewEvent : String
  work : WorkIdentity
  requester : String
  participants : Participants
  deriving DecidableEq, Repr

structure Decision where
  request : Request
  approver : String
  authorityAtDecision : Bool
  deriving DecidableEq, Repr

def requestActors (request : Request) : List String :=
  [request.requester, request.participants.issuer, request.participants.builder,
    request.participants.ontologyReviewer, request.participants.technicalReviewer]

/-- The host authenticates participant IDs and supplies the recorded authority
decision. The model computes independence from the authenticated IDs. -/
def approvalMatches (current : WorkIdentity) (activeRequest : Request)
    (decision : Decision) : Bool :=
  decision.authorityAtDecision &&
    decide (decision.request = activeRequest) &&
    decide (activeRequest.work = current) &&
    !((requestActors activeRequest).contains decision.approver)

theorem matchedApproval {current : WorkIdentity} {activeRequest : Request} {decision : Decision}
    (accepted : approvalMatches current activeRequest decision = true) :
    decision.request = activeRequest ∧ decision.request.work = current ∧
    decision.authorityAtDecision = true ∧
    decision.approver ∉ requestActors activeRequest := by
  simp [approvalMatches, Bool.and_eq_true] at accepted
  obtain ⟨⟨⟨authority, sameRequest⟩, currentWork⟩, independent⟩ := accepted
  exact ⟨sameRequest, sameRequest ▸ currentWork, authority, independent⟩

theorem staleWorkRejected {current : WorkIdentity} {activeRequest : Request} {decision : Decision}
    (stale : decision.request.work ≠ current) :
    approvalMatches current activeRequest decision = false := by
  cases matched : approvalMatches current activeRequest decision with
  | false => rfl
  | true => exact False.elim (stale (matchedApproval matched).2.1)

/-- This projection ignores guard truth and therefore considers every edge
that might be selected. Only a checked approval can establish a decision.
A changed head can make that decision stale without changing the graph state. -/
inductive Route (package : Package) : String → Option Decision → Prop where
  | initial : Route package package.initial none
  | clear (edge : Transition) (previous : Option Decision)
      (belongs : edge ∈ package.transitions) (effect : classify edge = some .clear)
      (source : Route package edge.fromState previous) : Route package edge.nextState none
  | request (edge : Transition) (previous : Option Decision)
      (belongs : edge ∈ package.transitions) (effect : classify edge = some .request)
      (source : Route package edge.fromState previous) : Route package edge.nextState none
  | approve (edge : Transition) (previous : Option Decision)
      (belongs : edge ∈ package.transitions) (effect : classify edge = some .approve)
      (source : Route package edge.fromState previous)
      (current : WorkIdentity) (active : Request) (decision : Decision)
      (verified : approvalMatches current active decision = true) :
      Route package edge.nextState (some decision)
  | preserve (edge : Transition) (previous : Option Decision)
      (belongs : edge ∈ package.transitions) (effect : classify edge = some .preserve)
      (source : Route package edge.fromState previous) : Route package edge.nextState previous

private theorem markUnapproved {package : Package} {bad : List String}
    (valid : certificate package bad = true) {state : String} {seen : Option Decision}
    (path : Route package state seen) : seen = none → bad.contains state = true := by
  simp only [certificate, Bool.and_eq_true, List.all_eq_true] at valid
  have edges := valid.1.2
  induction path with
  | initial => exact fun _ => valid.1.1
  | clear edge _ belongs effect _ _ =>
    exact fun _ => by simpa [allowedEdge, effect] using edges edge belongs
  | request edge _ belongs effect _ _ =>
    exact fun _ => by simpa [allowedEdge, effect] using edges edge belongs
  | approve => simp
  | preserve edge _ belongs effect _ ih =>
    intro h
    have input : edge.fromState ∈ bad := by simpa using ih h
    simpa [allowedEdge, effect, input] using edges edge belongs

theorem requiredStateHasDecision {package : Package} (qualified : check package = true)
    {state : String} {seen : Option Decision} (path : Route package state seen)
    (required : mustCarry package state = true) : ∃ decision, seen = some decision := by
  simp only [check, Bool.and_eq_true] at qualified
  have valid := qualified.2
  cases seen with
  | some decision => exact ⟨decision, rfl⟩
  | none =>
    have marked := markUnapproved valid path rfl
    simp only [certificate, Bool.and_eq_true, List.all_eq_true] at valid
    have membership : state ∈ possiblyUnapproved package := by simpa using marked
    have refused := valid.2 state membership
    simp [required] at refused

/-- An integration can use only the recorded approval. A fresh head read is
an input even if a hold resumes into the same state. -/
def usableApproval (current : WorkIdentity) (activeRequest : Request) :
    Option Decision → Bool
  | none => false
  | some decision => approvalMatches current activeRequest decision

theorem usableApprovalIsCurrent {current : WorkIdentity} {active : Request}
    {recorded : Option Decision} (accepted : usableApproval current active recorded = true) :
    ∃ decision, recorded = some decision ∧ decision.request = active ∧
      decision.request.work = current ∧ decision.authorityAtDecision = true ∧
      decision.approver ∉ requestActors active := by
  cases recorded with
  | none => simp [usableApproval] at accepted
  | some decision => exact ⟨decision, rfl, matchedApproval accepted⟩

end Tixology.Workflow.Approval

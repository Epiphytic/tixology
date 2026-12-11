import Approval
import Generated

open Tixology.Workflow Tixology.Workflow.Approval

set_option maxRecDepth 8192
set_option maxHeartbeats 1200000

private def fixture := Generated.package

private def replaceEdge (package : Package) (id : String) (f : Transition → Transition) :
    Package :=
  let transitions := package.transitions.map fun edge => if edge.id == build id then f edge else edge
  { package with transitions := transitions }

private def bypass (source : String) : Package :=
  replaceEdge fixture "technical-in-review-hold-resume-confirmed-transition"
    (fun edge => { edge with fromState := build source, nextState := build "ready-to-push" })

example : check fixture = true := by decide
example : check (bypass "technical-in-review-hold-confirmed") = false := by decide
example : check (replaceEdge fixture "approve-task-transition"
    (fun edge => { edge with evidence := [] })) = false := by decide
example : check (replaceEdge fixture "approve-task-transition"
    (fun edge => { edge with fromState := build "approval-request-ready" })) = false := by decide
example : check (replaceEdge fixture "integrate-transition"
    (fun edge => { edge with requireTrue := edge.requireTrue.filter (· != .integrationAuthorized) }))
    = false := by decide
example : check (replaceEdge fixture "integrate-transition"
    (fun edge => { edge with fromState := build "technical-in-review" })) = false := by decide
example : check (replaceEdge fixture "technical-in-review-hold-resume-confirmed-transition"
    (fun edge => { edge with eventKind := .automatic, nextState := build "ready-to-push" })) = false :=
  by decide

private def current : WorkIdentity := ⟨"task", "approval-enabled-package", "artifact", 1, 3, "first-head"⟩
private def participants : Participants := ⟨"issuer", "builder", "ontology", "technical"⟩
private def request : Request := ⟨"request", "technical-event", current, "phase", participants⟩
private def approval : Decision := ⟨request, "maintainer", true⟩

example : usableApproval current request (some approval) = true := by decide
example : usableApproval current request (some {approval with approver := "builder"}) = false :=
  by decide
example : usableApproval current {request with eventId := "another-request"} (some approval)
    = false := by decide
example : usableApproval {current with packageDigest := "different-pin"} request
    (some approval) = false := by decide
example : usableApproval current {request with technicalReviewEvent := "new-technical-event"}
    (some approval) = false := by decide

-- Environment observation while integration is held. The returned graph
-- state can carry the old decision, but the host cannot use it.
example : usableApproval {current with head := "new-head"} request (some approval) = false :=
  by decide
example : usableApproval {current with epoch := 4} request (some approval) = false := by decide
example : usableApproval {current with revision := 2} request (some approval) = false := by decide
example : usableApproval {current with artifact := "different-artifact"} request
    (some approval) = false := by decide
example :
    let reworked := {current with artifact := "second-artifact", revision := 2, epoch := 4}
    let newRequest := {request with eventId := "second-request", work := reworked}
    usableApproval reworked newRequest (some {approval with request := newRequest}) = true :=
  by decide

private structure Witness where
  stage : String := fixture.initial
  work : WorkIdentity := current
  request : Request := request
  recorded : Option Decision := none

private def follow (enforceCurrent : Bool) (state : Witness) (transition : String) : Option Witness := do
  let edge ← fixture.transitions.find? (fun candidate => candidate.id == build transition)
  if edge.fromState != state.stage then none
  else if enforceCurrent && usesApproval edge &&
      !usableApproval state.work state.request state.recorded then none
  else
    let effect ← classify edge
    let recorded ← match effect with
      | .preserve => some state.recorded
      | .clear => some none
      | .request =>
        if decide (state.request.work = state.work) then some none else none
      | .approve =>
        let next := {approval with request := state.request}
        if approvalMatches state.work state.request next then some (some next) else none
    some { state with stage := edge.nextState, recorded }

private def followAll (state : Witness) (transitions : List String)
    (enforceCurrent : Bool := true) : Option Witness :=
  transitions.foldlM (follow enforceCurrent) state

private def toDecision : List String :=
  ["accept-phase-transition", "enroll-transition", "claim-build-transition",
    "start-build-transition", "submit-transition", "dispatch-artifact-transition",
    "claim-ontology-review-transition", "approve-ontology-transition",
    "claim-technical-review-transition", "approve-technical-with-gate-transition",
    "request-approval-transition"]

private def throughHold : List String :=
  ["claim-integration-transition", "integrating-hold-request-transition",
    "integrating-hold-acknowledge-transition"]

private def finishAfterHold : List String :=
  ["integrating-hold-resume-confirmed-transition", "claim-integration-transition",
    "integrate-transition", "closeout-transition"]

private def doneAfterHold (changeHead : Bool) (enforceCurrent : Bool := true) : Option String := do
  let held ← followAll {} (toDecision ++ ["approve-task-transition"] ++ throughHold)
  let observed := if changeHead then {held with work := {held.work with head := "new-head"}} else held
  let finished ← followAll observed finishAfterHold enforceCurrent
  return finished.stage

#guard doneAfterHold false == some (build "done")
#guard doneAfterHold true == none

private def doneAfterRework : Option String := do
  let rejected ← followAll {} (toDecision ++ ["reject-task-transition", "enroll-rework-transition"])
  let rebuilt := {current with artifact := "second-artifact", revision := 2, epoch := 4}
  let next := {request with eventId := "second-request", technicalReviewEvent := "second-review", work := rebuilt}
  let finished ← followAll {rejected with work := rebuilt, request := next}
    (toDecision.drop 2 ++ ["approve-task-transition", "claim-integration-transition",
      "integrate-transition", "closeout-transition"])
  return finished.stage

#guard doneAfterRework == some (build "done")

-- Without the modeled current-work check, the same stale trace reaches done.
#guard doneAfterHold true false == some (build "done")

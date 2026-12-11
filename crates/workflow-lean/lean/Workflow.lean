namespace Tixology.Workflow

inductive Guard where
  | phaseReady
  | currentRevision
  | independentReviewer
  | activeRoleLease
  | reworkAvailable
  | independentIntegrator
  | integrationAuthorized
  | independentHoldController
  | independentMaintainer
  | freshEvent
  | approvalGateEnabled
  deriving BEq, DecidableEq, Repr

inductive EventKind where
  | signed
  | automatic
  deriving BEq, DecidableEq, Repr

inductive Denied where
  | unavailable
  | eventKind
  | guard
  | evidence
  deriving BEq, DecidableEq, Repr

structure Transition where
  id : String
  fromState : String
  role : String
  event : String
  nextState : String
  eventKind : EventKind
  requireTrue : List Guard
  requireFalse : List Guard
  evidence : List String
  operation : Option String
  boundaryFixtures : List String
  deriving BEq, DecidableEq, Repr

/-- Retain declarations that do not appear in a transition. -/
structure Definition where
  initial : String
  terminal : List String
  states : List String
  roles : List String
  signedEvents : List String
  automaticEvents : List String
  transitions : List Transition
  deriving Repr

structure Package extends Definition where
  id : String
  version : String
  deriving Repr

/-- Trusted facts from the host. The typed selector replaces the two derived lease
and revision fields. Freshness has no caller-settable field. -/
structure Facts where
  phaseReady : Bool := false
  currentRevision : Bool := false
  independentReviewer : Bool := false
  activeRoleLease : Bool := false
  reworkAvailable : Bool := false
  independentIntegrator : Bool := false
  integrationAuthorized : Bool := false
  independentHoldController : Bool := false
  independentMaintainer : Bool := false
  approvalGateEnabled : Bool := false
  deriving Repr

structure LeaseWindow where
  generation : String
  issuedAt : UInt64
  expiresAt : UInt64
  deriving Repr

structure SelectionState where
  stage : String
  revision : UInt64
  now : UInt64
  lastEventAt : UInt64
  lastSequence : UInt64
  lease : Option LeaseWindow
  acceptedRequests : List String
  deriving Repr

structure SelectionEvent where
  role : String
  event : String
  kind : EventKind
  revision : UInt64
  sequence : UInt64
  requestId : String
  leaseGeneration : Option String
  deriving Repr

def guardValue (facts : Facts) (fresh : Bool) : Guard → Bool
  | .phaseReady => facts.phaseReady
  | .currentRevision => facts.currentRevision
  | .independentReviewer => facts.independentReviewer
  | .activeRoleLease => facts.activeRoleLease
  | .reworkAvailable => facts.reworkAvailable
  | .independentIntegrator => facts.independentIntegrator
  | .integrationAuthorized => facts.integrationAuthorized
  | .independentHoldController => facts.independentHoldController
  | .independentMaintainer => facts.independentMaintainer
  | .freshEvent => fresh
  | .approvalGateEnabled => facts.approvalGateEnabled

def selectWithFreshness (package : Package) (state role event : String) (kind : EventKind)
    (facts : Facts) (fresh : Bool) (evidence : List String) : Except Denied Transition := do
  let rules := package.transitions.filter fun rule =>
    rule.fromState == state && rule.role == role && rule.event == event
  let some first := rules.head? | throw .unavailable
  if first.eventKind != kind then
    throw .eventKind
  let value := guardValue facts fresh
  let some rule := rules.find? (fun rule =>
    rule.requireTrue.all value && rule.requireFalse.all (fun guard => !value guard))
    | throw .guard
  if !rule.evidence.all evidence.contains then
    throw .evidence
  return rule

def evaluate (package : Package) (state role event : String) (kind : EventKind)
    (facts : Facts) (evidence : List String) : Except Denied Transition :=
  selectWithFreshness package state role event kind facts false evidence

def evaluateEvent (package : Package) (state : SelectionState) (event : SelectionEvent)
    (facts : Facts) (evidence : List String) : Except Denied Transition := do
  let active := state.lease.filter fun lease =>
    lease.issuedAt <= state.now && state.now < lease.expiresAt
  let generation := active.map LeaseWindow.generation
  if generation == some "" || generation != event.leaseGeneration then
    throw .guard
  let facts := { facts with
    currentRevision := event.revision == state.revision
    activeRoleLease := active.isSome }
  let fresh := state.now >= state.lastEventAt &&
    state.lastSequence.toNat + 1 == event.sequence.toNat &&
    !event.requestId.isEmpty && !state.acceptedRequests.contains event.requestId
  selectWithFreshness package state.stage event.role event.event event.kind facts fresh evidence

end Tixology.Workflow

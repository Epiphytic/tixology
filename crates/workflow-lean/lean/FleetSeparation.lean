namespace Tixology.FleetSeparation

inductive FleetRole where
  | builder
  | reviewer
  | reviewFixer
  | detachedIntegrator
  | releaseAgent
  | fleetOrchestrator
  | agentDoctor
  deriving BEq, DecidableEq, Repr

inductive Action where
  | read
  | write
  | claim
  | append
  | suggest
  | approve
  | secretsManage
  deriving BEq, DecidableEq, Repr

inductive ScopeKind where
  | deliveryTask
  | releaseTask
  | investigationTask
  | specRepo
  | historyRepo
  deriving BEq, DecidableEq, Repr

structure Grant where
  scope : ScopeKind
  action : Action
  delegable : Bool := false
  deriving BEq, DecidableEq, Repr

abbrev RoleGrants := List Grant

structure FleetSigners where
  builder : String
  reviewer : String
  reviewFixer : String
  detachedIntegrator : String
  releaseAgent : String
  releaseTagKey : String
  fleetOrchestrator : String
  agentDoctor : String
  deriving BEq, DecidableEq, Repr

inductive RequeueReason where
  | changesRequested
  | acceptanceInvalidated
  | resumed
  deriving BEq, DecidableEq, Repr

structure InvalidationResult where
  taskOpen : Bool
  reviewer : String
  requeueReason : RequeueReason
  deriving BEq, DecidableEq, Repr

inductive SymptomKind where
  | external
  | humanHold
  | harnessBug
  deriving BEq, DecidableEq, Repr

inductive SymptomClass where
  | externalFailure
  | harnessBug
  deriving BEq, DecidableEq, Repr

structure DoctorTickSummary where
  externalCount : Nat
  harnessBugCount : Nat
  backoffOnly : Bool
  filesBugProposal : Bool
  deriving BEq, DecidableEq, Repr

def officialRepository : String := "epiphytic/tixology"
def officialRepositoryId : Nat := 1481722192

def signerList (s : FleetSigners) : List String :=
  [ s.builder
  , s.reviewer
  , s.reviewFixer
  , s.detachedIntegrator
  , s.releaseAgent
  , s.releaseTagKey
  , s.fleetOrchestrator
  , s.agentDoctor
  ]

def listDistinct : List String → Bool
  | [] => true
  | x :: xs => !(xs.contains x) && listDistinct xs

def allSignersDisjoint (s : FleetSigners) : Bool :=
  listDistinct (signerList s)

def canonicalGrants : FleetRole → RoleGrants
  | .builder =>
    [ { scope := .deliveryTask, action := .read }
    , { scope := .deliveryTask, action := .claim }
    , { scope := .specRepo, action := .read }
    , { scope := .historyRepo, action := .read }
    ]
  | .reviewer =>
    [ { scope := .deliveryTask, action := .read }
    , { scope := .deliveryTask, action := .approve }
    , { scope := .specRepo, action := .read }
    , { scope := .historyRepo, action := .read }
    ]
  | .reviewFixer =>
    [ { scope := .deliveryTask, action := .read }
    , { scope := .deliveryTask, action := .claim }
    , { scope := .specRepo, action := .read }
    , { scope := .specRepo, action := .suggest }
    , { scope := .historyRepo, action := .read }
    ]
  | .detachedIntegrator =>
    [ { scope := .deliveryTask, action := .read }
    , { scope := .deliveryTask, action := .write }
    , { scope := .specRepo, action := .read }
    , { scope := .specRepo, action := .write }
    , { scope := .historyRepo, action := .read }
    , { scope := .historyRepo, action := .append }
    ]
  | .releaseAgent =>
    [ { scope := .deliveryTask, action := .read }
    , { scope := .releaseTask, action := .read }
    , { scope := .releaseTask, action := .write }
    , { scope := .specRepo, action := .read }
    , { scope := .historyRepo, action := .read }
    ]
  | .fleetOrchestrator =>
    [ { scope := .deliveryTask, action := .read, delegable := true }
    , { scope := .deliveryTask, action := .claim, delegable := true }
    , { scope := .deliveryTask, action := .write, delegable := false }
    , { scope := .specRepo, action := .read, delegable := true }
    , { scope := .historyRepo, action := .read, delegable := true }
    ]
  | .agentDoctor =>
    [ { scope := .deliveryTask, action := .read }
    , { scope := .investigationTask, action := .suggest }
    , { scope := .specRepo, action := .read }
    , { scope := .historyRepo, action := .read }
    ]

def hasGrant (grants : RoleGrants) (scope : ScopeKind) (action : Action) : Bool :=
  grants.any (fun g => g.scope == scope && g.action == action)

def canApproveDetachedReview (owner reviewer : String) (grants : RoleGrants) : Bool :=
  owner != reviewer && hasGrant grants .deliveryTask .approve

def canCloseOutDetachedReview
    (owner reviewer integrator acceptedHead observedHead : String)
    (grants : RoleGrants) : Bool :=
  owner != integrator &&
  reviewer != integrator &&
  owner != reviewer &&
  acceptedHead == observedHead &&
  hasGrant grants .deliveryTask .write

def invalidateAcceptance
    (owner reviewer integrator acceptedHead : String)
    (observedHead : Option String)
    (grants : RoleGrants) : Option InvalidationResult :=
  let headMismatch := match observedHead with
    | some obs => obs != acceptedHead
    | none => true
  if owner != integrator &&
     reviewer != integrator &&
     owner != reviewer &&
     headMismatch &&
     hasGrant grants .deliveryTask .write then
    some { taskOpen := true, reviewer := reviewer, requeueReason := .acceptanceInvalidated }
  else
    none

def routeRequeued : RequeueReason → FleetRole
  | .changesRequested => .reviewFixer
  | .acceptanceInvalidated => .reviewFixer
  | .resumed => .builder

def canReleaseAgentExecute
    (role : FleetRole)
    (grants : RoleGrants)
    (repo : String)
    (repoId : Nat)
    (prodMode allowProdDeploy isolated : Bool) : Bool :=
  role == .releaseAgent &&
  !allowProdDeploy &&
  isolated &&
  !hasGrant grants .deliveryTask .claim &&
  !hasGrant grants .deliveryTask .approve &&
  (!prodMode || (repo == officialRepository && repoId == officialRepositoryId))

def doctorMayMutateDelivery (grants : RoleGrants) : Bool :=
  hasGrant grants .deliveryTask .claim ||
  hasGrant grants .deliveryTask .approve ||
  hasGrant grants .deliveryTask .write ||
  hasGrant grants .deliveryTask .append ||
  hasGrant grants .deliveryTask .secretsManage ||
  hasGrant grants .deliveryTask .suggest

def classifySymptom : SymptomKind → SymptomClass
  | .external => .externalFailure
  | .humanHold => .externalFailure
  | .harnessBug => .harnessBug

def summarizeDoctorTick (symptoms : List SymptomKind) : DoctorTickSummary :=
  let classes := symptoms.map classifySymptom
  let extCount := (classes.filter (· == .externalFailure)).length
  let bugCount := (classes.filter (· == .harnessBug)).length
  { externalCount := extCount
  , harnessBugCount := bugCount
  , backoffOnly := extCount > 0 && bugCount == 0
  , filesBugProposal := bugCount > 0
  }

end Tixology.FleetSeparation

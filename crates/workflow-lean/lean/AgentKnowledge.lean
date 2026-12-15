import Init.Data.List.Sort.Lemmas

namespace Tixology.AgentKnowledge

structure Assignment where
  pinned : Nat
  pending : Option Nat

def propose (assignment : Assignment) (revision : Nat) : Assignment :=
  { assignment with pending := some revision }

def acknowledge (assignment : Assignment) (revision : Nat) : Assignment :=
  if assignment.pending == some revision then ⟨revision, none⟩ else assignment

structure Lease where
  generation : Nat
  expiresAt : Nat

def resume (assignment : Assignment) (lease : Lease) (authorized digestValid : Bool)
    (generation revision now : Nat) : Option Nat :=
  if authorized && generation == lease.generation && revision == assignment.pinned &&
      now < lease.expiresAt && digestValid then some assignment.pinned else none

inductive Action where
  | stop | rule (id : Nat) | information (id : Nat) | none
  deriving DecidableEq

def nextAction (ready : Bool) (rule information : Option Nat) : Action :=
  if !ready then .stop else
    match rule, information with
    | some id, _ => .rule id
    | none, some id => .information id
    | none, none => .none

structure DeliveryKey where
  session : Nat
  id : Nat
  revision : Nat
  deriving DecidableEq

inductive DeliveryMode where
  | automatic | explicit

def reset (delivered : List DeliveryKey) (session : Nat) : List DeliveryKey :=
  delivered.filter (·.session != session)

def deliver (delivered : List DeliveryKey) (key : DeliveryKey)
    (authorized required : Bool) (mode : DeliveryMode) : Bool × List DeliveryKey :=
  let present := authorized && (match mode with
    | .automatic => required && !(decide (key ∈ delivered))
    | .explicit => true)
  (present, if present then key :: delivered else delivered)

inductive Lifetime where
  | absolute (expiresAt : Nat)
  | session (generation expiresAt : Nat)
  | anchored (active : Bool)
  | permanent
  deriving DecidableEq

structure Memory where
  id : Nat
  score : Nat
  published : Bool
  authorized : Bool
  lifetime : Lifetime
  endedAt : Option Nat := none
  body : Option Nat := some 1
  scope : Option Nat := some 2
  evidence : List Nat := [3]
  audit : List Nat := [4]
  deriving DecidableEq

def active (now : Nat) (generation : Option Nat) : Lifetime → Bool
  | .absolute expiresAt => now < expiresAt
  | .session bound expiresAt => generation == some bound && now < expiresAt
  | .anchored stillActive => stillActive
  | .permanent => true

def visible (now : Nat) (generation : Option Nat) (record : Memory) : Bool :=
  record.published && record.authorized && record.endedAt.isNone &&
    active now generation record.lifetime

def read (now : Nat) (generation : Option Nat) (record : Memory) : Option Memory × Memory :=
  (if visible now generation record then some record else none, record)

def visibleRecords (now : Nat) (generation : Option Nat) (records : List Memory) : List Memory :=
  records.filter (visible now generation)

structure SearchResult where
  count : Nat
  page : List Memory

def search (now : Nat) (generation : Option Nat) (offset size : Nat)
    (records : List Memory) : SearchResult :=
  let visible := visibleRecords now generation records
  let ranked := visible.mergeSort (fun lhs rhs =>
    lhs.score > rhs.score || (lhs.score == rhs.score && lhs.id ≤ rhs.id))
  ⟨visible.length, (ranked.drop offset).take size⟩

def collectable (now grace : Nat) (record : Memory) : Bool :=
  let endTime := record.endedAt.orElse (fun _ => match record.lifetime with
    | .absolute expiresAt => some expiresAt
    | _ => none)
  endTime.any (fun time => time + grace ≤ now)

def collect (now grace : Nat) (record : Memory) : Memory :=
  if collectable now grace record then {record with body := none, scope := none} else record

def idAvailable (records : List Memory) (id : Nat) : Bool :=
  !(records.any (·.id == id))

end Tixology.AgentKnowledge

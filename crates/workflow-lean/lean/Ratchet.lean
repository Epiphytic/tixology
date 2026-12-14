namespace Tixology.Ratchet

structure Configuration where
  target : Nat
  window : Nat

structure Observation where
  revision : Nat
  series : Nat
  decision : Nat
  acceptedAt : Nat
  expectedVersion : Nat
  score : Option Nat
  deriving Repr

structure Accepted where
  revision : Nat
  series : Nat
  decision : Nat
  acceptedAt : Nat
  deriving Repr

structure State where
  floor : Nat
  series : Option Nat := none
  window : List (Nat × Nat) := []
  accepted : List Accepted := []
  lastAt : Nat := 0
  deriving Repr

inductive Result where
  | fresh | replay | refused
  deriving BEq, Repr

def floorAfter (config : Configuration) (floor : Nat) (scores : List Nat) : Nat :=
  if scores.length = config.window then max floor (scores.foldr min config.target) else floor

def previousWindow (state : State) (series : Nat) : List (Nat × Nat) :=
  if state.series = some series then state.window else []

def record (config : Configuration) (now : Nat) (state : State) (input : Observation) : State × Result :=
  if input.acceptedAt > now then (state, .refused) else
  match input.score with
  | none => (state, .refused)
  | some score =>
    match state.accepted.find? (fun row => row.revision == input.revision) with
    | some previous =>
      (state, if previous.series = input.series ∧ previous.decision = input.decision ∧ previous.acceptedAt = input.acceptedAt
              then .replay else .refused)
    | none =>
      if input.expectedVersion ≠ state.accepted.length ∨ input.acceptedAt < state.lastAt ∨ score < state.floor
          ∨ (state.accepted.any (fun row => row.decision == input.decision))
          ∨ state.accepted.length ≥ 4096 then (state, .refused) else
        let previous := previousWindow state input.series
        let window := (previous.drop (previous.length + 1 - config.window)) ++ [(input.revision, score)]
        let receipt : Accepted := ⟨input.revision, input.series, input.decision, input.acceptedAt⟩
        ({ floor := floorAfter config state.floor (window.map Prod.snd), series := some input.series,
           window := window, accepted := receipt :: state.accepted, lastAt := input.acceptedAt }, .fresh)

end Tixology.Ratchet

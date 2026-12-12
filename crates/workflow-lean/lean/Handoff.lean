import Workflow

namespace Tixology.Workflow.Handoff

deriving instance DecidableEq for SelectionEvent

structure Receipt where
  request : SelectionEvent
  edge : Transition

inductive Result where
  | denied
  | replay (prior : Receipt)
  | commit (next : Receipt)

def Result.isReplay : Result → Bool
  | .replay _ => true
  | _ => false

def Result.isCommit : Result → Bool
  | .commit _ => true
  | _ => false

/-- The host authenticates the request and resolves its actor-scoped receipt
    in one transaction. The request ID must bind all evidence bytes. -/
def deliver (p : Package) (s : SelectionState) (e : SelectionEvent)
    (f : Facts) (evidence : List String) (prior : Option Receipt) : Result :=
  match prior with
  | some old => if old.request = e then .replay old else .denied
  | none =>
    match evaluateEvent p s e f evidence with
    | .error _ => .denied
    | .ok t => .commit ⟨e, t⟩

variable {p : Package} {s : SelectionState} {e : SelectionEvent}
  {f : Facts} {ev : List String} {old : Option Receipt}

theorem singleSuccessor {a b : Receipt}
    (first : deliver p s e f ev old = .commit a)
    (second : deliver p s e f ev old = .commit b) : a = b :=
  Result.commit.inj (first.symm.trans second)

theorem occupiedSlotCannotCommit (r : Receipt) :
    (deliver p s e f ev (some r)).isCommit = false := by
  simp only [deliver]
  split <;> rfl

theorem replayOnly (r : Receipt) :
    deliver p s r.request f ev (some r) = .replay r := by
  simp [deliver]

theorem generationFenced
    (mismatch : ((s.lease.filter fun l => l.issuedAt <= s.now && s.now < l.expiresAt).map
      LeaseWindow.generation) != e.leaseGeneration) :
    deliver p s e f ev none = .denied := by
  simp [deliver, evaluateEvent, mismatch]
  rfl

theorem expiredGenerationFenced {l : LeaseWindow} {g : String}
    (held : s.lease = some l) (expired : l.expiresAt ≤ s.now)
    (supplied : e.leaseGeneration = some g) :
    deliver p s e f ev none = .denied := by
  apply generationFenced
  simp [held, supplied, UInt64.not_lt.mpr expired]

end Tixology.Workflow.Handoff

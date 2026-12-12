import Handoff

open Tixology.Workflow Handoff

private def edge : Transition :=
  ⟨"handoff", "build", "builder", "submit", "review", .signed,
    [.activeRoleLease, .currentRevision, .freshEvent], [], ["artifact"], none, []⟩
private def pkg : Package :=
  { id := "test", version := "1", initial := "build", terminal := ["review"],
    states := ["build", "review"], roles := ["builder"], signedEvents := ["submit"],
    automaticEvents := [], transitions := [edge] }
private def start : SelectionState :=
  ⟨"build", 1, 4, 1, 1, some ⟨"lease-2", 2, 5⟩, []⟩
private def submit : SelectionEvent :=
  ⟨"builder", "submit", .signed, 1, 2, "req", some "lease-2"⟩
private def attempt (s := start) (e := submit) (prior : Option Receipt := none) :=
  deliver pkg s e {} ["artifact"] prior

#guard (attempt start submit none).isCommit
#guard !(attempt {start with now := 5} submit none).isCommit
#guard !(attempt start {submit with leaseGeneration := some "lease-1"} none).isCommit
#guard !(attempt start {submit with revision := 0} none).isCommit
#guard !(attempt {start with acceptedRequests := ["req"]} submit none).isCommit
#guard (attempt {start with now := 5} submit (some ⟨submit, edge⟩)).isReplay
#guard !(attempt start {submit with revision := 2} (some ⟨submit, edge⟩)).isReplay

#print axioms singleSuccessor
#print axioms replayOnly
#print axioms generationFenced
#print axioms expiredGenerationFenced

-- A different request can be valid against the same original snapshot.
-- It cannot replace the receipt that won that sequence.
private def contender : SelectionEvent := {submit with requestId := "other"}
#guard (attempt start contender none).isCommit
#guard !(attempt start contender (some ⟨submit, edge⟩)).isCommit
#guard !(attempt start contender (some ⟨submit, edge⟩)).isReplay
#guard (attempt {start with now := 2} submit none).isCommit
#guard !(attempt {start with now := 1} submit none).isCommit
#guard !(attempt {start with now := 0} submit none).isCommit
#guard !(attempt {start with now := 2, lastSequence := UInt64.size.toUInt64 - 1}
                  {submit with sequence := 0} none).isCommit
#print axioms occupiedSlotCannotCommit

-- An occupied slot returns the recorded edge or a rejection, even if the
-- caller supplies another input state, another role or different evidence.
example (p : Package) (s : SelectionState) (e : SelectionEvent) (facts : Facts)
    (ev : List String) (r : Receipt) :
    deliver p s e facts ev (some r) =
      if r.request = e then .replay r else .denied :=
  singleSuccessor r

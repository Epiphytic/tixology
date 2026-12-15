import Std

namespace GraphSafety

structure Rule where
  goal : String
  needs : List String
  opaqueRoute : Bool

abbrev Facts := List String

def enabled (allowOpaque : Bool) (known : Facts) (r : Rule) : Bool :=
  (!r.opaqueRoute || allowOpaque) && r.needs.all (fun f => decide (f ∈ known))

def step (rules : List Rule) (allowOpaque : Bool) (known : Facts) : Facts :=
  known ++ ((rules.filter (enabled allowOpaque known)).map Rule.goal).filter
    (fun f => decide (f ∉ known))

def rounds (rules : List Rule) (allowOpaque : Bool) (initial : Facts) : Nat → Facts
  | 0 => initial
  | n + 1 => step rules allowOpaque (rounds rules allowOpaque initial n)

def closure (rules : List Rule) (allowOpaque : Bool) (initial : Facts) :=
  rounds rules allowOpaque initial rules.length

def Closed (rules : List Rule) (allowOpaque : Bool) (known : Facts) : Prop :=
  ∀ r ∈ rules, (r.opaqueRoute = false ∨ allowOpaque = true) →
    (∀ f ∈ r.needs, f ∈ known) → r.goal ∈ known

-- A fact is justified only when it belongs to every rule-closed extension.
def Entails (rules : List Rule) (allowOpaque : Bool) (initial : Facts) (goal : String) : Prop :=
  ∀ model : Facts, initial ⊆ model → Closed rules allowOpaque model → goal ∈ model

theorem sound (rules : List Rule) (allowOpaque : Bool) (initial : Facts) (n : Nat) :
    ∀ goal ∈ rounds rules allowOpaque initial n, Entails rules allowOpaque initial goal := by
  induction n with
  | zero => exact fun _ h _ sub _ => sub h
  | succ n ih =>
    intro goal h model sub closed
    rcases List.mem_append.mp h with old | added
    · exact ih goal old model sub closed
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp (List.mem_filter.mp added).1
    obtain ⟨member, he⟩ := List.mem_filter.mp hr
    simp [enabled] at he
    exact closed r member he.1 (fun f hf => ih f (he.2 f hf) model sub closed)

theorem preserves (rules : List Rule) (allowOpaque : Bool) (initial : Facts) (n : Nat) :
    initial ⊆ rounds rules allowOpaque initial n := by
  induction n with
  | zero => exact fun _ h => h
  | succ n ih => exact fun _ h => List.mem_append.mpr (Or.inl (ih h))

theorem fixed_closed (rules : List Rule) (allowOpaque : Bool) (known : Facts)
    (fixed : step rules allowOpaque known = known) : Closed rules allowOpaque known := by
  intro r hr route deps
  by_cases present : r.goal ∈ known
  · exact present
  have he : enabled allowOpaque known r = true := by
    simp [enabled, route]
    exact deps
  have added : r.goal ∈ step rules allowOpaque known :=
    List.mem_append.mpr (.inr (List.mem_filter.mpr
      ⟨List.mem_map.mpr ⟨r, List.mem_filter.mpr ⟨hr, he⟩, rfl⟩, by simp [present]⟩))
  exact fixed ▸ added

theorem complete_at_fixpoint (rules : List Rule) (allowOpaque : Bool) (initial : Facts)
    (goal : String) (fixed : step rules allowOpaque (closure rules allowOpaque initial) =
      closure rules allowOpaque initial) (h : Entails rules allowOpaque initial goal) :
    goal ∈ closure rules allowOpaque initial :=
  h _ (preserves rules allowOpaque initial rules.length) (fixed_closed _ _ _ fixed)

def classify (rules : List Rule) (initial external unknown : Facts) (goal : String) : String :=
  if goal ∈ closure rules false initial then "feasible"
  else if goal ∈ closure rules false (initial ++ external) then "conditional"
  else
    let upper := closure rules true (initial ++ external ++ unknown)
    if goal ∈ upper || step rules true upper != upper then "unknown" else "infeasible"

theorem feasible_supported (rules : List Rule) (i e u : Facts) (g : String)
    (h : classify rules i e u g = "feasible") : Entails rules false i g := by
  unfold classify at h
  split at h
  · exact sound rules false i rules.length g (by assumption)
  · split at h <;> simp_all <;> split at h <;> contradiction

theorem entails_monotone (rules : List Rule) (allowOpaque : Bool) (i j : Facts) (g : String)
    (sub : i ⊆ j) (h : Entails rules allowOpaque i g) : Entails rules allowOpaque j g := by
  intro model inc closed
  exact h model (fun _ hf => inc (sub hf)) closed

theorem conditional_supported (rules : List Rule) (i e u : Facts) (g : String)
    (h : classify rules i e u g = "conditional") :
    g ∉ closure rules false i ∧ Entails rules false (i ++ e) g := by
  unfold classify at h
  split at h
  · contradiction
  · split at h
    · exact ⟨by assumption, sound rules false (i ++ e) rules.length g (by assumption)⟩
    · dsimp only at h
      split at h <;> contradiction

theorem infeasible_excludes_upper (rules : List Rule) (i e u : Facts) (g : String)
    (h : classify rules i e u g = "infeasible") : ¬ Entails rules true (i ++ e ++ u) g := by
  unfold classify at h
  split at h
  · contradiction
  split at h
  · contradiction
  dsimp only at h
  split at h
  · contradiction
  rename_i absent
  simp at absent
  intro justified
  rw [List.append_assoc] at justified
  exact absent.1 (complete_at_fixpoint _ _ _ _ absent.2 justified)

theorem infeasible_excludes_subset (rules : List Rule) (i e u assumptions : Facts) (g : String)
    (h : classify rules i e u g = "infeasible")
    (sub : assumptions ⊆ i ++ e ++ u) : ¬ Entails rules true assumptions g := by
  intro justified
  exact infeasible_excludes_upper rules i e u g h
    (entails_monotone rules true assumptions (i ++ e ++ u) g sub justified)

def facts (s : String) : Facts :=
  if s == "-" then [] else s.splitOn ","

def readRule (s : String) : IO Rule := do
  let hidden := s.startsWith "!"
  let [g, deps] := (if hidden then (s.drop 1).toString else s).splitOn ":"
    | throw (IO.userError "invalid graph rule")
  pure ⟨g, facts deps, hidden⟩

end GraphSafety

open GraphSafety

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "expected one graph fixture")
  let mut count := 0
  for row in (← IO.FS.readFile path).splitOn "\n" do
    if row.isEmpty || row.startsWith "#" then continue
    let [goal, i, e, u, r, want] := row.splitOn "\t"
      | throw (IO.userError "expected six graph fields")
    let rules ← if r == "-" then pure [] else (r.splitOn ";").mapM readRule
    let got := classify rules (facts i) (facts e) (facts u) goal
    unless got == want do
      throw (IO.userError s!"case {count + 1}: expected {want}, got {got}")
    count := count + 1
  if count == 0 then throw (IO.userError "empty graph fixture")
  IO.println s!"{count} graph vectors verified"

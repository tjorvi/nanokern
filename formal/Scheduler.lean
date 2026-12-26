import Std

/-! Scheduler ownership at synchronization boundaries. A thread ID denotes
one lifetime. CPU identity is position in the fixed list of lanes. -/
namespace Scheduler

abbrev Tid := Nat

inductive Mode where
  | online | draining | parked

structure Lane where
  mode : Mode
  current : Option Tid
  queue : List Tid

structure State where
  shared : List Tid
  cpus : List Lane
  blocked : List Tid
  retired : List Tid

def Lane.threads (c : Lane) := c.current.toList ++ c.queue

/-- Replace exactly one CPU record. The untouched prefix and suffix are
identical, including their order. -/
inductive Edit (old new : Lane) : List Lane → List Lane → Prop where
  | atIndex (before after : List Lane) :
      Edit old new (before ++ old :: after) (before ++ new :: after)

/-- Internal to a locked dispatch. The picked thread is held by the
dispatcher until installed. No intermediate state is externally visible. -/
inductive Pick (t : Tid) : List Tid → List Lane → List Tid → List Lane → Prop where
  | shared {q cs} : Pick t (t :: q) cs q cs
  | localOrSteal {cur q cs ds} (pop : Edit ⟨.online, cur, t :: q⟩ ⟨.online, cur, q⟩ cs ds) :
      Pick t [] cs [] ds

inductive Event where
  | rearrange
  | block (t : Tid)
  | wake (t : Tid)
  | exit (t : Tid)

inductive Step (s : State) : Event → State → Prop where
  | dispatch {t q cs ds rest}
      (take : Pick t s.shared s.cpus q cs)
      (install : Edit ⟨.online, none, rest⟩ ⟨.online, some t, rest⟩ cs ds) :
      Step s .rearrange { s with shared := q, cpus := ds }
  | localYield {a b q ds}
      (rotate : Edit ⟨.online, some a, b :: q⟩ ⟨.online, some b, q ++ [a]⟩ s.cpus ds) :
      Step s .rearrange { s with cpus := ds }
  | rotate {a b q cs ds es rest cur front back}
      (take : Pick b s.shared s.cpus q cs)
      (switch : Edit ⟨.online, some a, rest⟩ ⟨.online, some b, rest⟩ cs ds)
      (put : Edit ⟨.online, cur, front ++ back⟩
                  ⟨.online, cur, front ++ a :: back⟩ ds es) :
      Step s .rearrange { s with shared := q, cpus := es }
  | drain {cur q ds}
      (move : Edit ⟨.online, cur, q⟩ ⟨.draining, cur, []⟩ s.cpus ds) :
      Step s .rearrange { s with shared := s.shared ++ q, cpus := ds }
  | withdraw {cur ds}
      (detach : Edit ⟨.draining, cur, []⟩ ⟨.parked, none, []⟩ s.cpus ds) :
      Step s .rearrange { s with shared := s.shared ++ cur.toList, cpus := ds }
  | admit {mode cur ds}
      (enable : Edit ⟨mode, cur, []⟩ ⟨.online, cur, []⟩ s.cpus ds) :
      Step s .rearrange { s with cpus := ds }
  | block {t mode q ds}
      (stop : Edit ⟨mode, some t, q⟩ ⟨mode, none, q⟩ s.cpus ds) :
      Step s (.block t) { s with cpus := ds, blocked := t :: s.blocked }
  | wake {t front back} (wait : s.blocked = front ++ t :: back) :
      Step s (.wake t) { s with shared := s.shared ++ [t], blocked := front ++ back }
  | exit {t mode q ds}
      (stop : Edit ⟨mode, some t, q⟩ ⟨mode, none, q⟩ s.cpus ds) :
      Step s (.exit t) { s with cpus := ds, retired := t :: s.retired }

/- The abstract scheduler forgets placement and order. Counts retain
multiplicity, so even a duplicate that hides a loss is detectable. -/
structure View where
  runnable : Nat
  blocked : Nat
  retired : Nat

def View.total (v : View) := v.runnable + v.blocked + v.retired

def view (s : State) (t : Tid) : View :=
  ⟨s.shared.count t + (s.cpus.flatMap Lane.threads).count t,
    s.blocked.count t, s.retired.count t⟩

def delta (t x : Tid) : Nat := if x == t then 1 else 0

def Change (t : Tid) (a : View) (e : Event) (b : View) : Prop :=
  match e with
  | .rearrange => b = a
  | .block x => a.runnable = b.runnable + delta t x ∧
      b.blocked = a.blocked + delta t x ∧ b.retired = a.retired
  | .wake x => b.runnable = a.runnable + delta t x ∧
      a.blocked = b.blocked + delta t x ∧ b.retired = a.retired
  | .exit x => a.runnable = b.runnable + delta t x ∧
      b.retired = a.retired + delta t x ∧ b.blocked = a.blocked

theorem Edit.balance {a b cs ds} (edit : Edit a b cs ds) (t : Tid) :
    (cs.flatMap Lane.threads).count t + b.threads.count t =
    (ds.flatMap Lane.threads).count t + a.threads.count t := by
  cases edit
  simp only [List.flatMap_append, List.flatMap_cons, List.count_append]
  omega

theorem Pick.balance {x q cs r ds} (take : Pick x q cs r ds) (t : Tid) :
    q.count t + (cs.flatMap Lane.threads).count t =
    r.count t + (ds.flatMap Lane.threads).count t + delta t x := by
  cases take with
  | shared => simp [List.count_cons, delta]; omega
  | localOrSteal pop =>
    have h := pop.balance t
    simp [Lane.threads, List.count_cons, delta] at h ⊢
    omega

theorem refinement {s u e} (m : Step s e u) (t : Tid) :
    Change t (view s t) e (view u t) := by
  cases m
  case' dispatch take install =>
    have h := take.balance t
    have i := install.balance t
  case' rotate take switch put =>
    have h := take.balance t
    have i := switch.balance t
    have j := put.balance t
  case' localYield edit => have h := edit.balance t
  case' drain edit => have h := edit.balance t
  case' withdraw edit => have h := edit.balance t
  case' admit edit => have h := edit.balance t
  case' block edit => have h := edit.balance t
  case' exit edit => have h := edit.balance t
  case wake wait => simp [Change, view, wait, List.count_cons, delta]; omega
  all_goals
    simp [Change, view, Lane.threads, List.count_cons, delta] at *
    <;> omega

def Unique (s : State) := ∀ t, (view s t).total ≤ 1

inductive Trace (s : State) : State → Prop where
  | start : Trace s s
  | more {u v e} : Trace s u → Step u e v → Trace s v

variable {s u : State}

theorem conservation (run : Trace s u) (t : Tid) :
    (view u t).total = (view s t).total ∧
    (view s t).retired ≤ (view u t).retired := by
  induction run with
  | start => exact ⟨rfl, Nat.le_refl _⟩
  | @more a b e _ m ih =>
    have h := refinement m t
    cases e <;> simp only [Change, View.total] at *
    · rw [h]; exact ih
    all_goals omega

theorem exclusive (initial : Unique s) (run : Trace s u) : Unique u := by
  intro t
  rw [(conservation run t).1]
  exact initial t

theorem retired_stays_out (initial : Unique s) (run : Trace s u) {t : Tid}
    (dead : t ∈ s.retired) : (view u t).runnable = 0 ∧ (view u t).blocked = 0 := by
  have bound := exclusive initial run t
  have mono := (conservation run t).2
  have pos : 0 < (view s t).retired := List.count_pos_iff.mpr dead
  unfold View.total at bound
  omega

/-- Two different positions in the CPU list cannot run the same thread. -/
theorem no_double_run (ok : Unique s) {a b : Lane} {t : Tid}
    {left middle right : List Lane} (split : s.cpus = left ++ a :: (middle ++ b :: right))
    (first : a.current = some t) (second : b.current = some t) : False := by
  have bound := ok t
  simp [View.total, view, split, Lane.threads, first, second] at bound
  omega

theorem running_not_queued (ok : Unique s) {cpu : Lane} {t : Tid}
    {left right : List Lane} (split : s.cpus = left ++ cpu :: right)
    (running : cpu.current = some t) :
    t ∉ s.shared ∧ t ∉ s.cpus.flatMap Lane.queue ∧ t ∉ s.blocked ∧ t ∉ s.retired := by
  have bound := ok t
  have le (xs : List Lane) :
      (xs.flatMap Lane.queue).count t ≤ (xs.flatMap Lane.threads).count t := by
    induction xs with
    | nil => exact Nat.le_refl _
    | cons c cs ih =>
      simp only [List.flatMap_cons, Lane.threads, List.count_append]
      omega
  have l := le left
  have r := le right
  simp only [← List.count_eq_zero, View.total, view, split, List.flatMap_append,
    List.flatMap_cons, Lane.threads, running, List.count_append] at bound ⊢
  simp at bound
  omega

/-- A trace consisting only of CPU and queue changes, including arbitrary
interleavings of local yield, stealing, drain, withdrawal and readmission. -/
inductive Shuffle (s : State) : State → Prop where
  | start : Shuffle s s
  | more {a b} : Shuffle s a → Step a .rearrange b → Shuffle s b

theorem runnable_conserved (run : Shuffle s u) (t : Tid) :
    (view u t).runnable = (view s t).runnable := by
  induction run with
  | start => rfl
  | more _ m ih =>
    have eq : view _ t = view _ t := refinement m t
    rw [eq, ih]

/-- Draining CPUs may finish an existing turn, but have no queued work.
Parked CPUs also have no running thread. -/
def Lane.safe (c : Lane) : Prop :=
  match c.mode with
  | .online => True
  | .draining => c.queue = []
  | .parked => c.queue = [] ∧ c.current = none

def Safe (cs : List Lane) := ∀ c ∈ cs, Lane.safe c

theorem Edit.safe {a b cs ds} (edit : Edit a b cs ds)
    (ok : Safe cs) (preserve : a.safe → b.safe) : Safe ds := by
  cases edit
  simp [Safe] at *
  grind

theorem Pick.safe {t q cs r ds} (take : Pick t q cs r ds) (ok : Safe cs) : Safe ds := by
  cases take with
  | shared => exact ok
  | localOrSteal pop => exact pop.safe ok (fun _ => trivial)

theorem capacity_safe (initial : Safe s.cpus) (run : Trace s u) : Safe u.cpus := by
  induction run with
  | start => exact initial
  | more _ m ih =>
    cases m with
    | dispatch take install => exact install.safe (take.safe ih) (fun _ => trivial)
    | rotate take switch put =>
      exact put.safe (switch.safe (take.safe ih) (fun _ => trivial)) (fun _ => trivial)
    | wake _ => exact ih
    | block stop | exit stop =>
      apply stop.safe ih
      simp [Lane.safe]
      split <;> simp_all
    | localYield edit | drain edit | withdraw edit | admit edit =>
      exact edit.safe ih (by simp [Lane.safe])

/-- A batch of distinct starts on the shared queue, before dispatch. -/
def boot (threads : List Tid) (cpus : Nat) : State :=
  ⟨threads, List.replicate cpus ⟨.online, none, []⟩, [], []⟩

theorem boot_safe {threads : List Tid} (distinct : threads.Nodup) (n : Nat) :
    Unique (boot threads n) ∧ Safe (boot threads n).cpus := by
  have empty : (boot threads n).cpus.flatMap Lane.threads = [] := by
    induction n with
    | zero => rfl
    | succ n ih =>
      unfold boot at *
      simp [List.replicate_succ, Lane.threads] at ih ⊢
  constructor
  · intro t
    simp [view, View.total, empty]
    change threads.count t ≤ 1
    clear empty
    induction threads with
    | nil => simp
    | cons x xs ih =>
      obtain ⟨fresh, tail⟩ := List.nodup_cons.mp distinct
      by_cases same : x = t
      · subst x
        simp [List.count_eq_zero.mpr fresh]
      · simpa [List.count_cons, same] using ih tail
  · intro c member
    have eq := (List.mem_replicate.mp member).2
    rw [eq]
    trivial

namespace Example

-- CPU 1 has one queued peer when a capacity reduction races local_yield.
def before : State := ⟨[], [⟨.online, none, []⟩, ⟨.online, some 1, [2]⟩], [], []⟩
def after (a b : Tid) : State :=
  ⟨[a,b], [⟨.online, none, []⟩, ⟨.parked, none, []⟩], [], []⟩

theorem withdrawal_race : Shuffle before (after 1 2) ∧ Shuffle before (after 2 1) := by
  let first : List Lane := [⟨.online, none, []⟩]
  have rotate : Step before .rearrange
      { before with cpus := first ++ [⟨.online, some 2, [1]⟩] } :=
    .localYield (a := 1) (b := 2) (q := []) (.atIndex first [])
  constructor
  · exact .more (.more (.more .start rotate)
      (.drain (cur := some 2) (q := [1]) (.atIndex first [])))
      (.withdraw (cur := some 2) (.atIndex first []))
  · exact .more (.more .start
      (.drain (cur := some 1) (q := [2]) (.atIndex first [])))
      (.withdraw (cur := some 1) (.atIndex first []))

theorem steal : Step before .rearrange
    ⟨[], [⟨.online, some 2, []⟩, ⟨.online, some 1, []⟩], [], []⟩ :=
  .dispatch (t := 2) (rest := [])
    (.localOrSteal (cur := some 1) (q := []) (.atIndex [⟨.online, none, []⟩] []))
    (.atIndex [] [⟨.online, some 1, []⟩])

end Example
end Scheduler

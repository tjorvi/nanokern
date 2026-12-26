import Scheduler
import Locks

/-! Scheduling at publication boundaries. A lane is addressed by its CPU
index. Each lock projection carries its own visibility stamps for that lane,
but every projection must agree on the shared lock word and holders. -/
namespace Interlock
open Scheduler
abbrev Bank := Locks.CPU → Locks.State

def Agrees (b : Bank) := ∀ i,
  (b i).gate.word = (b 0).gate.word ∧ (b i).gate.holders = (b 0).gate.holders

structure World where
  queues : State
  locks : Bank
  past : Nat → Nat → Option Lane

def start (q : State) : World := ⟨q, fun _ => Locks.initial, fun _ _ => none⟩

/-- A stale accessor would see the old lane, including its old queue. -/
def read (w : World) (i stamp : Nat) : Option Lane :=
  if stamp < (w.locks i).latest then w.past i stamp else w.queues.cpus[i]?

/-- One projected atomic operation or stutter per lane. A shared lock
acquisition/release is reflected in all projections. -/
structure Sync (w : World) (b : Bank) : Prop where
  move : ∀ i, w.locks i = b i ∨ Locks.Step i (w.locks i) (b i)
  agree : Agrees b

def publish (w : World) (b : Bank) (q : State) : World :=
  ⟨q, b, fun i n =>
    if n = (w.locks i).latest ∧ n < (b i).latest then w.queues.cpus[i]?
    else w.past i n⟩

/-- Queue edits publish a new version. Shared edits additionally check
that the dispatcher owns the shared lock. -/
structure Write (w : World) (b : Bank) (actor i : Nat) (old : Lane) : Prop where
  reads : ∃ stamp, Locks.Access i (w.locks i) actor stamp ∧ read w i stamp = some old
  release : (b i).latest = (w.locks i).latest + 1

def Held (w : World) (actor : Nat) := actor ∈ (w.locks 0).gate.holders

/-- Concrete indexed operations. Side conditions on placement and order
are evaluated using the caller's view, never an assumed Scheduler.Step. -/
inductive Op (w : World) (b : Bank) (c : Nat) : Event → State → Prop where
  | control : Op w b c .rearrange w.queues
  | rotateLocal {a t q} (active : (w.locks c).localActive = true)
      (access : Write w b c c ⟨.online, some a, t :: q⟩) :
      Op w b c .rearrange { w.queues with
        cpus := w.queues.cpus.set c ⟨.online, some t, q ++ [a]⟩ }
  | drain {i cur q} (held : Held w c) (access : Write w b c i ⟨.online, cur, q⟩) :
      Op w b c .rearrange { w.queues with
        shared := w.queues.shared ++ q
        cpus := w.queues.cpus.set i ⟨.draining, cur, []⟩ }
  | withdraw {cur} (held : Held w c) (access : Write w b c c ⟨.draining, cur, []⟩) :
      Op w b c .rearrange { w.queues with
        shared := w.queues.shared ++ cur.toList
        cpus := w.queues.cpus.set c ⟨.parked, none, []⟩ }
  | admit {i mode cur} (held : Held w c) (access : Write w b c i ⟨mode, cur, []⟩) :
      Op w b c .rearrange { w.queues with cpus := w.queues.cpus.set i ⟨.online, cur, []⟩ }
  | dispatch {t q rest} (held : Held w c) (head : w.queues.shared = t :: q)
      (access : Write w b c c ⟨.online, none, rest⟩) :
      Op w b c .rearrange { w.queues with
        shared := q
        cpus := w.queues.cpus.set c ⟨.online, some t, rest⟩ }
  | steal {i cur t q} (held : Held w c) (empty : w.queues.shared = [])
      (other : i ≠ c) (source : Write w b c i ⟨.online, cur, t :: q⟩)
      (dest : Write w b c c ⟨.online, none, []⟩) :
      Op w b c .rearrange { w.queues with
        cpus := (w.queues.cpus.set i ⟨.online, cur, q⟩).set c ⟨.online, some t, []⟩ }
  | block {mode t q} (held : Held w c) (access : Write w b c c ⟨mode, some t, q⟩) :
      Op w b c (.block t) { w.queues with
        cpus := w.queues.cpus.set c ⟨mode, none, q⟩
        blocked := t :: w.queues.blocked }
  | wake {front t back} (held : Held w c) (wait : w.queues.blocked = front ++ t :: back) :
      Op w b c (.wake t) { w.queues with
        shared := w.queues.shared ++ [t]
        blocked := front ++ back }
  | exit {mode t q} (held : Held w c) (access : Write w b c c ⟨mode, some t, q⟩) :
      Op w b c (.exit t) { w.queues with
        cpus := w.queues.cpus.set c ⟨mode, none, q⟩
        retired := t :: w.queues.retired }

inductive Move (w : World) : Event → World → Prop where
  | commit {b actor e q} (sync : Sync w b) (op : Op w b actor e q) :
      Move w e (publish w b q)

inductive Run (q : State) : World → Prop where
  | init : Run q (start q)
  | more {w v e} : Run q w → Move w e v → Run q v

variable {q : State} {w v : World} {i c : Nat} {l : Lane} {b : Bank} {e : Event}

theorem projections (run : Run q w) : Agrees w.locks ∧ ∀ j, Locks.Reachable j (w.locks j) := by
  induction run with
  | init => exact ⟨fun _ => ⟨rfl, rfl⟩, fun _ => .start⟩
  | more _ m ih =>
    cases m with
    | commit sync _ =>
      refine ⟨sync.agree, fun j => ?_⟩
      rcases sync.move j with same | step
      · simpa only [publish, ← same] using ih.2 j
      · exact .next (ih.2 j) step

theorem Write.fresh (write : Write w b c i l) (locks : ∀ j, Locks.Reachable j (w.locks j)) :
    w.queues.cpus[i]? = some l := by
  obtain ⟨stamp, access, loaded⟩ := write.reads
  have fresh := Locks.sees_latest (locks i) access
  simpa [read, Nat.not_lt.mpr fresh] using loaded

theorem Write.current (write : Write w b c i l) (run : Run q w) :
    w.queues.cpus[i]? = some l := write.fresh (projections run).2

theorem conflicting_writers {b' : Bank} {d : Nat} {l' : Lane} (run : Run q w)
    (a : Write w b c i l) (other : Write w b' d i l') : c = d ∧ l = l' := by
  obtain ⟨_, first, _⟩ := a.reads
  obtain ⟨_, second, _⟩ := other.reads
  exact ⟨Locks.exclusive_access ((projections run).2 i) first second,
    Option.some.inj ((a.current run).symm.trans (other.current run))⟩

theorem indexed {cs : List Lane} (atLane : cs[i]? = some l) (new : Lane) :
    Edit l new cs (cs.set i new) := by
  obtain ⟨bound, eq⟩ := List.getElem?_eq_some_iff.mp atLane
  have split : cs.take i ++ l :: cs.drop (i+1) = cs := by
    rw [← eq, ← List.drop_eq_getElem_cons bound, List.take_append_drop]
  have edit := Edit.atIndex (old := l) (new := new) (cs.take i) (cs.drop (i+1))
  rw [split] at edit
  have update : cs.set i new = cs.take i ++ new :: cs.drop (i+1) := by
    conv => lhs; arg 1; rw [← split]
    rw [List.set_append_right _ _ (by simp; omega), List.length_take_of_le (by omega), Nat.sub_self]
    rfl
  rw [update]
  exact edit

/-- Forget synchronization only after proving that each observed input
is the lane at the correct index. Control steps leave the queues alone. -/
theorem simulate (locks : ∀ j, Locks.Reachable j (w.locks j)) (move : Move w e v) :
    (e = .rearrange ∧ w.queues = v.queues) ∨ Step w.queues e v.queues := by
  cases move with
  | commit sync op =>
    simp only [publish]
    cases op with
    | control => exact .inl ⟨rfl, rfl⟩
    | rotateLocal _ a => exact .inr (.localYield (indexed (a.fresh locks) _))
    | drain _ a => exact .inr (.drain (indexed (a.fresh locks) _))
    | withdraw _ a => exact .inr (.withdraw (indexed (a.fresh locks) _))
    | admit _ a => exact .inr (.admit (indexed (a.fresh locks) _))
    | dispatch _ head a =>
      exact .inr (.dispatch (by rw [head]; exact .shared) (indexed (a.fresh locks) _))
    | steal _ empty other src dst =>
      apply Or.inr
      apply Step.dispatch
      · rw [empty]
        exact .localOrSteal (indexed (src.fresh locks) _)
      · apply indexed
        rw [List.getElem?_set_ne other]
        exact dst.fresh locks
    | block _ a => exact .inr (.block (indexed (a.fresh locks) _))
    | wake _ wait => exact .inr (.wake wait)
    | exit _ a => exact .inr (.exit (indexed (a.fresh locks) _))

theorem simulation (run : Run q w) (move : Move w e v) :
    (e = .rearrange ∧ w.queues = v.queues) ∨ Step w.queues e v.queues :=
  simulate (projections run).2 move

theorem projects (run : Run q w) : Trace q w.queues := by
  induction run with
  | init => exact .start
  | more prev m ih =>
    rcases simulation prev m with ⟨_, same⟩ | step
    · rw [← same]; exact ih
    · exact .more ih step

theorem safety (run : Run q w) (unique : Unique q) (safe : Safe q.cpus) :
    Unique w.queues ∧ Safe w.queues.cpus ∧
    ∀ t, (view w.queues t).total = (view q t).total := by
  have trace := projects run
  exact ⟨exclusive unique trace, capacity_safe safe trace, fun t => (conservation trace t).1⟩

theorem rearrange (run : Run q w) (m : Move w .rearrange v) (t : Tid) :
    (view v.queues t).runnable = (view w.queues t).runnable := by
  rcases simulation run m with ⟨_, same⟩ | step
  · rw [same]
  · exact runnable_conserved (.more .start step) t

theorem one_dispatcher {d : Nat} (run : Run q w) (a : Held w c) (other : Held w d) : c = d :=
  Locks.Gate.exclusive (Locks.invariant ((projections run).2 0)).1.gate a other

/-- A shared lock holder reserving a busy lane cannot yet edit it. -/
theorem reservation_excludes_write (run : Run q w) (pending : (w.locks i).waiting = true)
    (held : Held w c) : ¬ Write w b c i l := by
  have p := projections run
  have ok := (Locks.invariant (p.2 i)).1
  have noHome := (ok.foreign (by simp [ok.remoteFlag, pending])).2
  have owner : c ∈ (w.locks i).gate.holders := by rw [(p.1 i).2]; exact held
  intro write
  obtain ⟨_, use, _⟩ := write.reads
  cases use with
  | direct mine => exact noHome mine
  | localRun _ => exact noHome owner
  | remote _ active => simp [ok.phase pending] at active

namespace Example

-- CPU 0 starts with thread 1 running and 2 queued. CPU 1 waits to steal.
def source : State := ⟨[], [⟨.online, some 1, [2]⟩, ⟨.online, none, []⟩], [], []⟩

def rotating : Bank := fun i => if i = 0 then Locks.Example.rotating else Locks.initial
def acquired : Bank := fun i => { rotating i with gate := (rotating i).gate.take 1 true }
def reserved : Bank := fun i => if i = 0 then Locks.Example.reserved else acquired i
def released : Bank := fun i => if i = 0 then Locks.Example.released else acquired i
def observing : Bank := fun i => if i = 0 then Locks.Example.borrowed else acquired i
def stolen : Bank := fun i =>
  if i = 0 then Locks.remoteRelease (observing i)
  else if i = 1 then Locks.directWrite (observing i) else observing i

def rotatingWorld := publish (start source) rotating source
def locked := publish rotatingWorld acquired source
def waiting := publish locked reserved source
def rotated : State := ⟨[], [⟨.online, some 2, [1]⟩, ⟨.online, none, []⟩], [], []⟩
def rotatedWorld := publish waiting released rotated
def ready := publish rotatedWorld observing rotated
def result : State := ⟨[], [⟨.online, some 2, []⟩, ⟨.online, some 1, []⟩], [], []⟩
def finalState := publish ready stolen result

theorem wait_reached : Run source waiting := by
  have ra : Run source rotatingWorld := by
    refine .more .init (.commit (actor := 0) ?_ .control)
    constructor
    · intro i
      by_cases h : i = 0
      · subst i; exact .inr (.localEnter (by decide) rfl rfl)
      · exact .inl (by simp [rotating, h, start])
    · intro i; unfold rotating; split <;> exact ⟨rfl, rfl⟩
  have rb : Run source locked := by
    refine .more ra (.commit (actor := 1) ?_ .control)
    constructor
    · intro i
      right
      refine Locks.Step.acquire 1 true ?_ ?_
      · by_cases h : i = 0 <;> simp [rotatingWorld, publish, rotating, h, Locks.Example.rotating, Locks.initial]
      · intro eq; subst i; rfl
    · intro i; unfold acquired rotating; split <;> exact ⟨rfl, rfl⟩
  refine .more rb (.commit (actor := 1) ?_ .control)
  constructor
  · intro i
    by_cases h : i = 0
    · subst i; exact .inr (.reserve 1 (by decide) (by decide) rfl rfl rfl)
    · exact .inl (by simp [reserved, h, locked, publish])
  · intro i; by_cases h : i = 0
    · subst i; exact ⟨rfl, rfl⟩
    · simp [reserved, acquired, rotating, h]; exact ⟨rfl, rfl⟩

theorem rotation : Run source rotatedWorld := by
  refine .more wait_reached (.commit (actor := 0) ?_
    (.rotateLocal (a := 1) (t := 2) (q := []) rfl ⟨⟨_, .localRun rfl, rfl⟩, rfl⟩))
  constructor
  · intro i
    by_cases h : i = 0
    · subst i; exact .inr (.localLeave rfl)
    · exact .inl (by simp [released, reserved, waiting, publish, h])
  · intro i; by_cases h : i = 0
    · subst i; exact ⟨rfl, rfl⟩
    · simp [released, acquired, rotating, h]; exact ⟨rfl, rfl⟩

theorem observed : Run source ready := by
  refine .more rotation (.commit (actor := 1) ?_ .control)
  constructor
  · intro i
    by_cases h : i = 0
    · subst i; exact .inr (.observe rfl rfl)
    · exact .inl (by simp [observing, released, rotatedWorld, publish, h])
  · intro i; by_cases h : i = 0
    · subst i; exact ⟨rfl, rfl⟩
    · simp [observing, acquired, rotating, h]; exact ⟨rfl, rfl⟩

theorem contested_steal : Run source finalState := by
  refine .more observed (.commit (actor := 1) ?_
    (.steal (i := 0) (cur := some 2) (t := 1) (q := []) (by unfold Held; decide) rfl (by decide)
      ⟨⟨_, .remote (by decide) rfl, rfl⟩, rfl⟩ ⟨⟨_, .direct (by decide), rfl⟩, rfl⟩))
  constructor
  · intro i
    by_cases h : i = 0
    · subst i; exact .inr (.leave rfl)
    by_cases k : i = 1
    · subst i; exact .inr (.direct (by decide))
    · exact .inl (by simp [stolen, h, k, ready, publish])
  · intro i; by_cases h : i = 0
    · subst i; exact ⟨rfl, rfl⟩
    · simp [stolen, observing, acquired, rotating, h]; split <;> exact ⟨rfl, rfl⟩

/-- Version zero really does contain the tempting stale queue. No legal
writer can use that image to take thread 2 after the rotation. -/
theorem stale_steal_impossible :
    read ready 0 0 = some ⟨.online, some 1, [2]⟩ ∧
    ∀ bank cur rest, ¬ Write ready bank 1 0 ⟨.online, cur, 2 :: rest⟩ := by
  refine ⟨rfl, ?_⟩
  intro bank cur rest write
  have eq := write.current observed
  change some (Lane.mk .online (some 2) [1]) = _ at eq
  cases eq

end Example

theorem Write.changes_version (a : Write w b c i l) (j : Nat)
    (same : (b j).latest = (w.locks j).latest) : i ≠ j := by
  intro eq
  subst j
  have := a.release
  omega

/-- Every changed lane is published. An unchanged stamp rules out an
unrecorded queue edit, even for either half of a two-lane steal. -/
theorem stable_version (move : Move w e v) (j : Nat)
    (same : (v.locks j).latest = (w.locks j).latest) :
    v.queues.cpus[j]? = w.queues.cpus[j]? := by
  cases move with
  | commit _ op =>
    simp only [publish] at same ⊢
    cases op with
    | control | wake _ _ => rfl
    | steal _ _ _ src dst =>
      rw [List.getElem?_set_ne (dst.changes_version j same),
          List.getElem?_set_ne (src.changes_version j same)]
    | rotateLocal _ a | drain _ a | withdraw _ a | admit _ a
    | dispatch _ _ a | block _ a | exit _ a =>
      exact List.getElem?_set_ne (a.changes_version j same)

end Interlock

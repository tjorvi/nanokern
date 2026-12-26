import Interlock

/-! Split next_ready / switch_to on the idle stealing path. The temporary
thread is owned by the shared-lock holder. Its source lane is released
before installation, so that CPU can already perform local rotations. -/
namespace Transfer
open Scheduler Interlock

structure Cargo where
  cpu : Nat
  tid : Tid

abbrev Pending := Option Cargo
def idle : Lane := ⟨.online, none, []⟩
def running (t : Tid) : Lane := ⟨.online, some t, []⟩

/-- Ghost assignment at removal, before the physical destination runs. -/
def logical (w : World) : Pending → State
  | none => w.queues
  | some p => { w.queues with cpus := w.queues.cpus.set p.cpu (running p.tid) }

def Owned (w : World) : Pending → Prop
  | none => True
  | some p => Held w p.cpu ∧ w.queues.cpus[p.cpu]? = some idle

def Valid (w : World) (p : Pending) :=
  Agrees w.locks ∧ (∀ j, Locks.Reachable j (w.locks j)) ∧ Owned w p

/-- During a steal the dispatcher stays inside the shared critical section.
Control steps may include contenders and local lock acquisition. No second
shared operation is started until the dispatcher consumes its saved ID. -/
inductive Micro : World → Pending → Event → World → Pending → Prop where
  | normal {w e v} (m : Move w e v) : Micro w none e v none
  | pop {w b i c cur t rest stamp}
      (sync : Sync w b) (held : Held w c) (keep : c ∈ (b 0).gate.holders)
      (empty : w.queues.shared = []) (other : i ≠ c)
      (source : Write w b c i ⟨.online, cur, t :: rest⟩)
      (dest : Locks.Access c (w.locks c) c stamp) (ready : read w c stamp = some idle) :
      Micro w none .rearrange
        (publish w b { w.queues with cpus := w.queues.cpus.set i ⟨.online, cur, rest⟩ })
        (some ⟨c,t⟩)
  | control {w b p} (sync : Sync w b) (keep : p.cpu ∈ (b 0).gate.holders) :
      Micro w (some p) .rearrange (publish w b w.queues) (some p)
  | rotate {w b p i a t rest} (sync : Sync w b) (keep : p.cpu ∈ (b 0).gate.holders)
      (active : (w.locks i).localActive = true)
      (lane : Write w b i i ⟨.online, some a, t :: rest⟩) :
      Micro w (some p) .rearrange
        (publish w b { w.queues with cpus := w.queues.cpus.set i ⟨.online, some t, rest ++ [a]⟩ })
        (some p)
  | install {w b p} (sync : Sync w b) (held : Held w p.cpu)
      (dest : Write w b p.cpu p.cpu idle) :
      Micro w (some p) .rearrange
        (publish w b { w.queues with cpus := w.queues.cpus.set p.cpu (running p.tid) }) none

inductive Execution (q : State) : World → Pending → Prop where
  | init : Execution q (start q) none
  | more {w p e v r} : Execution q w p → Micro w p e v r → Execution q v r

variable {w v : World} {p r : Pending} {e : Event} {q : State} {b : Bank}

theorem sync_valid (ok : Valid w p) (sync : Sync w b) :
    ∀ j, Locks.Reachable j (b j) := by
  intro j
  rcases sync.move j with same | step
  · rw [← same]; exact ok.2.1 j
  · exact .next (ok.2.1 j) step

/-- The destination cannot run a local callback while holding the lock.
In particular, no explicit index exclusion is needed on Micro.rotate. -/
theorem distinct {cargo : Cargo} {i} (ok : Valid w (some cargo))
    (active : (w.locks i).localActive = true) : i ≠ cargo.cpu := by
  intro eq
  have own : Held w cargo.cpu := ok.2.2.1
  apply (Locks.invariant (ok.2.1 i)).1.serial active
  rw [(ok.1 i).2, eq]
  exact own

theorem preserves (ok : Valid w p) (m : Micro w p e v r) : Valid v r := by
  cases m with
  | normal move =>
    cases move with
    | commit sync _ => exact ⟨sync.agree, sync_valid ok sync, trivial⟩
  | pop sync held keep empty other src dest ready =>
    have fresh := Locks.sees_latest (ok.2.1 _) dest
    refine ⟨sync.agree, sync_valid ok sync, keep, ?_⟩
    simp only [publish, List.getElem?_set_ne other]
    simpa [Interlock.read, Nat.not_lt.mpr fresh] using ready
  | control sync keep => exact ⟨sync.agree, sync_valid ok sync, keep, ok.2.2.2⟩
  | rotate sync keep active lane =>
    refine ⟨sync.agree, sync_valid ok sync, keep, ?_⟩
    simp only [publish, List.getElem?_set_ne (distinct ok active)]
    exact ok.2.2.2
  | install sync _ _ => exact ⟨sync.agree, sync_valid ok sync, trivial⟩

theorem valid (run : Execution q w p) : Valid w p := by
  induction run with
  | init => exact ⟨fun _ => ⟨rfl,rfl⟩, fun _ => .start, trivial⟩
  | more _ m ih => exact preserves ih m

theorem simulation (ok : Valid w p) (m : Micro w p e v r) :
    (e = .rearrange ∧ logical w p = logical v r) ∨ Step (logical w p) e (logical v r) := by
  cases m with
  | normal move => exact simulate ok.2.1 move
  | pop sync held keep empty other src dest ready =>
    have fresh := Locks.sees_latest (ok.2.1 _) dest
    simp only [logical, publish, running]
    right
    apply Step.dispatch
    · rw [empty]
      exact .localOrSteal (indexed (src.fresh ok.2.1) _)
    · apply indexed
      rw [List.getElem?_set_ne other]
      simpa [Interlock.read, Nat.not_lt.mpr fresh, idle] using ready
  | control _ _ => exact .inl ⟨rfl,rfl⟩
  | rotate sync keep active lane =>
    have ne := distinct ok active
    right
    simp only [logical, publish]
    rw [List.set_comm _ _ ne]
    apply Step.localYield
    apply indexed
    rw [List.getElem?_set_ne (Ne.symm ne)]
    exact lane.fresh ok.2.1
  | install _ _ _ => exact .inl ⟨rfl,rfl⟩

theorem projects (run : Execution q w p) : Trace q (logical w p) := by
  induction run with
  | init => exact .start
  | more prev m ih =>
    rcases simulation (valid prev) m with ⟨_, same⟩ | step
    · rw [← same]; exact ih
    · exact .more ih step

def carried (t : Tid) : Pending → Nat
  | none => 0
  | some cargo => delta t cargo.tid

/-- Count physical threads plus the dispatcher's one temporary owner. -/
theorem counts (ok : Valid w p) (t : Tid) :
    (view (logical w p) t).runnable = (view w.queues t).runnable + carried t p ∧
    (view (logical w p) t).total = (view w.queues t).total + carried t p := by
  cases p with
  | none => exact ⟨rfl, rfl⟩
  | some cargo =>
    have dest : w.queues.cpus[cargo.cpu]? = some idle := ok.2.2.2
    have h := (indexed dest (running cargo.tid)).balance t
    simp [view, View.total, logical, carried, delta, Lane.threads, idle, running, List.count_cons] at h ⊢
    omega

theorem physical_safety (initial : Unique q) (run : Execution q w p) (t : Tid) :
    (view w.queues t).total + carried t p = (view q t).total ∧
    (view w.queues t).total + carried t p ≤ 1 := by
  rw [← (counts (valid run) t).2, (conservation (projects run) t).1]
  exact ⟨rfl, initial t⟩

theorem in_flight {cargo : Cargo} (initial : Unique q) (run : Execution q w (some cargo)) :
    (view w.queues cargo.tid).total = 0 ∧ Held w cargo.cpu ∧
    w.queues.cpus[cargo.cpu]? = some idle := by
  have bound := (physical_safety initial run cargo.tid).2
  simp [carried, delta] at bound
  exact ⟨bound, (valid run).2.2⟩

theorem runnable (run : Execution q w p) (m : Micro w p .rearrange v r) (t : Tid) :
    (view v.queues t).runnable + carried t r = (view w.queues t).runnable + carried t p := by
  have ok := valid run
  rw [← (counts (preserves ok m) t).1, ← (counts ok t).1]
  rcases simulation ok m with ⟨_, same⟩ | step
  · rw [same]
  · exact runnable_conserved (.more .start step) t

namespace Example

-- CPU 1 steals thread 2. CPU 0 rotates 1 → 3 before CPU 1 installs 2.
def source : State := ⟨[], [⟨.online, some 1, [2,3]⟩, idle], [], []⟩
def removed : State := ⟨[], [⟨.online, some 1, [3]⟩, idle], [], []⟩
def rotated : State := ⟨[], [⟨.online, some 3, [1]⟩, idle], [], []⟩
def done : State := ⟨[], [⟨.online, some 3, [1]⟩, running 2], [], []⟩
def cargo : Cargo := ⟨1,2⟩

def acquired : Bank := fun _ => { Locks.initial with gate := Locks.initial.gate.take 1 false }
def visiting : Bank := fun i => if i = 0 then
    { acquired i with remoteBit := true, visiting := true, remoteSeen := Locks.laneAcquire (acquired i) }
  else acquired i
def released : Bank := fun i => if i = 0 then Locks.remoteRelease (visiting i) else acquired i
def rotating : Bank := fun i => if i = 0 then
    { released i with localBit := true, localActive := true,
                       homeSeen := max (released i).homeSeen (released i).lanePublished }
  else acquired i
def switched : Bank := fun i => if i = 0 then Locks.localRelease (rotating i) else acquired i
def installed : Bank := fun i => if i = 1 then Locks.directWrite (switched i) else switched i

def locked := publish (start source) acquired source
def ready := publish locked visiting source
def picked := publish ready released removed
def yielding := publish picked rotating removed
def resumed := publish yielding switched rotated
def result := publish resumed installed done

theorem unique_source : Unique source := by
  intro t
  simp [source, idle, view, View.total, Lane.threads, List.count_cons]
  grind

theorem picked_reachable : Execution source picked (some cargo) := by
  have a : Execution source locked none := by
    refine .more .init (.normal (.commit (actor := 1) ?_ .control))
    exact ⟨fun _ => .inr (.acquire 1 false rfl (fun _ => rfl)), fun _ => ⟨rfl,rfl⟩⟩
  have b : Execution source ready none := by
    refine .more a (.normal (.commit (actor := 1) ?_ .control))
    constructor
    · intro i
      by_cases h : i = 0
      · subst i; exact .inr (.visit 1 (by decide) (by decide) rfl rfl rfl)
      · exact .inl (by simp [visiting, h, locked, publish])
    · intro i; unfold visiting; split <;> exact ⟨rfl,rfl⟩
  refine .more b (.pop (i := 0) (cur := some 1) (rest := [3]) ?_
    (by unfold Held; decide) (by decide) rfl (by decide)
    ⟨⟨_, .remote (by decide) rfl, rfl⟩, rfl⟩ (.direct (by decide)) rfl)
  constructor
  · intro i
    by_cases h : i = 0
    · subst i; exact .inr (.leave rfl)
    · exact .inl (by simp [released, visiting, h, ready, publish])
  · intro i; by_cases h : i = 0
    · subst i; exact ⟨rfl,rfl⟩
    · simp only [released, if_neg h, if_pos]; exact ⟨rfl,rfl⟩

theorem rotated_before_install : Execution source resumed (some cargo) := by
  have enter : Execution source yielding (some cargo) := by
    refine .more picked_reachable (.control ?_ (by decide))
    constructor
    · intro i
      by_cases h : i = 0
      · subst i; exact .inr (.localEnter (by decide) rfl rfl)
      · exact .inl (by simp [rotating, released, h, picked, publish])
    · intro i; by_cases h : i = 0
      · subst i; exact ⟨rfl,rfl⟩
      · simp only [rotating, if_neg h, if_pos]; exact ⟨rfl,rfl⟩
  refine .more enter (.rotate (i := 0) (a := 1) (t := 3) (rest := [])
    ?_ (by decide) rfl ⟨⟨_, .localRun rfl, rfl⟩, rfl⟩)
  constructor
  · intro i
    by_cases h : i = 0
    · subst i; exact .inr (.localLeave rfl)
    · exact .inl (by simp [switched, rotating, h, yielding, publish])
  · intro i; by_cases h : i = 0
    · subst i; exact ⟨rfl,rfl⟩
    · simp only [switched, if_neg h, if_pos]; exact ⟨rfl,rfl⟩

theorem completed : Execution source result none := by
  refine .more rotated_before_install (.install ?_ (by unfold Held; decide)
    ⟨⟨_, .direct (by decide), rfl⟩, rfl⟩)
  constructor
  · intro i
    by_cases h : i = 1
    · subst i; exact .inr (.direct (by decide))
    · exact .inl (by simp [installed, h, resumed, publish])
  · intro i; by_cases h : i = 1
    · subst i; exact ⟨rfl,rfl⟩
    · by_cases k : i = 0
      · subst i; exact ⟨rfl,rfl⟩
      · simp [installed, switched, h, k]; exact ⟨rfl,rfl⟩

theorem safe_result : Unique done := exclusive unique_source (projects completed)

end Example
end Transfer

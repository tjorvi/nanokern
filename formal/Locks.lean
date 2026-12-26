import Std

/-! Projection of machine/smp.rs onto LOCK and one arbitrary lane.
The word transitions follow atomic modification order. Failed probes and
sleeping are stutters. Only a successful acquire can authorize access. -/
namespace Locks

abbrev CPU := Nat
inductive Word where
  | free | held | contended
  deriving DecidableEq

/-- The holder list is ghost state, independent of the lock word.
The stamps summarize published writes and the holder's acquired view. -/
structure Gate where
  word : Word
  holders : List CPU
  published : Nat
  seen : Nat

def Gate.valid (g : Gate) : Prop :=
  (g.word = .free ∧ g.holders = []) ∨
  (g.word ≠ .free ∧ ∃ c, g.holders = [c])

def Gate.owner (g : Gate) := g.holders.head?

def Gate.credit (g : Gate) := if g.word = .free then g.published else g.seen

/-- Fast CAS and the successful slow swap both read FREE with Acquire.
A failed slow swap changes the word but does not grant ownership. -/
def Gate.take (g : Gate) (c : CPU) (slow : Bool) : Gate :=
  { g with word := if slow then .contended else .held,
           holders := c :: g.holders, seen := g.published }

def Gate.drop (g : Gate) (c : CPU) : Gate :=
  { g with word := .free, holders := g.holders.erase c, published := g.seen }

theorem Gate.exclusive {g : Gate} (ok : g.valid) {a b : CPU}
    (x : a ∈ g.holders) (y : b ∈ g.holders) : a = b := by
  rcases ok with ⟨_, empty⟩ | ⟨_, _, single⟩ <;> simp_all

/-! Visibility contract. A stamp k means all protected writes through
version k are visible. Program order retains the issuing CPU's stamp.
Acquire imports the stamp from the release it observes. The caller must
justify those reads-from edges, including the contended lane case. -/
structure State where
  gate : Gate
  localBit : Bool
  remoteBit : Bool
  localActive : Bool
  waiting : Bool
  visiting : Bool
  latest : Nat
  homeSeen : Nat
  lanePublished : Nat
  remoteSeen : Nat

def initial : State :=
  ⟨⟨.free, [], 0, 0⟩, false, false, false, false, false, 0, 0, 0, 0⟩

/-- Each completed section may write a new version. The global owner
accessing its own lane bypasses the access word. Local and remote sections
publish through the lane word. Remote also carries the stamp to unlock. -/
def localRelease (s : State) : State :=
  { s with
    localBit := false, localActive := false,
    latest := s.latest + 1, lanePublished := s.latest + 1, homeSeen := s.latest + 1 }

def remoteRelease (s : State) : State :=
  { s with
    remoteBit := false, visiting := false,
    latest := s.latest + 1, lanePublished := s.latest + 1,
    gate := { s.gate with seen := s.latest + 1 } }

def directWrite (s : State) : State :=
  { s with
    latest := s.latest + 1, homeSeen := s.latest + 1,
    gate := { s.gate with seen := s.latest + 1 } }

def laneAcquire (s : State) := max s.gate.seen s.lanePublished

/-- home identifies the CPU whose lane is projected. A CPU cannot start a
second path while executing its local callback (masked IRQs, no nesting).
A visitor returns before its caller may unlock or visit again. -/
inductive Step (home : CPU) (s : State) : State → Prop where
  | acquire (c : CPU) (slow : Bool) (free : s.gate.word = .free)
      (serial : c = home → s.localActive = false) :
      Step home s { s with gate := s.gate.take c slow }
  | contend (busy : s.gate.word ≠ .free) :
      Step home s { s with gate := { s.gate with word := .contended } }
  | unlock (c : CPU) (held : c ∈ s.gate.holders)
      (returned : s.visiting = false) (notWaiting : s.waiting = false) :
      Step home s { s with gate := s.gate.drop c }
  | direct (mine : home ∈ s.gate.holders) : Step home s (directWrite s)
  | localEnter (serial : home ∉ s.gate.holders)
      (casLocal : s.localBit = false) (casRemote : s.remoteBit = false) :
      Step home s { s with
        localBit := true, localActive := true,
        homeSeen := max s.homeSeen s.lanePublished }
  | localLeave (active : s.localActive = true) : Step home s (localRelease s)
  -- Successful try_visit or fetch_or observing LOCAL clear.
  | visit (c : CPU) (held : c ∈ s.gate.holders) (foreign : c ≠ home)
      (outer : s.visiting = false) (notWaiting : s.waiting = false)
      (clear : s.localBit = false) :
      Step home s { s with remoteBit := true, visiting := true, remoteSeen := laneAcquire s }
  -- fetch_or observes LOCAL set. REMOTE reserves priority, not access.
  | reserve (c : CPU) (held : c ∈ s.gate.holders) (foreign : c ≠ home)
      (outer : s.visiting = false) (notWaiting : s.waiting = false)
      (busy : s.localBit = true) :
      Step home s { s with remoteBit := true, waiting := true }
  | observe (waiting : s.waiting = true) (clear : s.localBit = false) :
      Step home s { s with waiting := false, visiting := true, remoteSeen := laneAcquire s }
  | leave (active : s.visiting = true) : Step home s (remoteRelease s)

structure Safe (home : CPU) (s : State) : Prop where
  gate : s.gate.valid
  localFlag : s.localBit = s.localActive
  remoteFlag : s.remoteBit = (s.waiting || s.visiting)
  foreign : s.remoteBit = true → s.gate.word ≠ .free ∧ home ∉ s.gate.holders
  serial : s.localActive = true → home ∉ s.gate.holders
  exclusive : s.visiting = true → s.localActive = false
  phase : s.waiting = true → s.visiting = false

variable {home : CPU} {s u : State}

theorem safe_step (ok : Safe home s) (m : Step home s u) : Safe home u := by
  obtain ⟨gate, lf, rf, foreign, serial, exclusive, phase⟩ := ok
  unfold Gate.valid at gate
  cases m with
  | acquire c slow free =>
    have empty : s.gate.holders = [] := by grind
    cases slow <;> constructor <;> simp [Gate.valid, Gate.take, empty] <;> grind
  | unlock c held =>
    have only : s.gate.holders = [c] := by grind
    constructor <;> simp [Gate.valid, Gate.drop, only] <;> grind
  | visit c held different _ _ _ | reserve c held different _ _ _ =>
    have only : s.gate.holders = [c] := by grind
    constructor <;> simp [Gate.valid, only] <;> grind
  | _ =>
    constructor <;> simp [Gate.valid, localRelease, remoteRelease, directWrite] <;> grind

/-- No single channel suffices. Every next accessor has two ways of
learning about the previous write. Only an active path may use its view. -/
structure Visible (s : State) : Prop where
  localPath : s.latest ≤ max s.homeSeen s.lanePublished
  remotePath : s.latest ≤ max s.gate.credit s.lanePublished
  directPath : s.latest ≤ max s.homeSeen s.gate.credit
  localReads : s.localActive = true → s.latest ≤ s.homeSeen
  remoteReads : s.visiting = true → s.latest ≤ s.remoteSeen

theorem visible_step (ok : Safe home s) (v : Visible s) (m : Step home s u) :
    Visible u := by
  have busy (held : s.gate.holders ≠ []) : s.gate.word ≠ .free := by
    rcases ok.gate with ⟨_, h⟩ | ⟨h, _⟩ <;> first | assumption | contradiction
  have remote : s.visiting = true ∨ s.waiting = true → s.gate.word ≠ .free := by
    intro h
    exact (ok.foreign (by rw [ok.remoteFlag]; grind)).1
  obtain ⟨l, r, d, lr, rr⟩ := v
  cases m with
  | acquire c slow free _ =>
    cases slow <;> constructor <;> simp_all [Gate.take, Gate.credit]
  | contend h =>
    constructor <;> simp_all [Gate.credit]
  | unlock c held _ _ =>
    have h := busy (by intro e; simp [e] at held)
    constructor <;> simp_all [Gate.drop, Gate.credit]
  | direct mine =>
    have h := busy (by intro e; simp [e] at mine)
    have noLocal : s.localActive = false := by
      have := ok.serial
      grind
    have noRemote : s.visiting = false := by
      have := ok.foreign
      have := ok.remoteFlag
      grind
    constructor <;> simp [directWrite, Gate.credit, h, noLocal, noRemote] <;> omega
  | localEnter _ _ _ =>
    constructor <;> simp_all <;> omega
  | localLeave active =>
    have none : s.visiting = false := by
      have := ok.exclusive
      grind
    constructor <;> simp [localRelease, none] <;> omega
  | visit c held _ _ _ _ =>
    have h := busy (by intro e; simp [e] at held)
    constructor <;> simp_all [laneAcquire, Gate.credit] <;> omega
  | reserve _ _ _ _ _ _ => exact ⟨l, r, d, lr, rr⟩
  | observe wait _ =>
    have h := remote (.inr wait)
    constructor <;> simp_all [laneAcquire, Gate.credit] <;> omega
  | leave active =>
    have h := remote (.inl active)
    constructor <;> simp [remoteRelease, Gate.credit, h, ok.exclusive active] <;> omega

inductive Reachable (home : CPU) : State → Prop where
  | start : Reachable home initial
  | next {a b} : Reachable home a → Step home a b → Reachable home b

theorem invariant (run : Reachable home s) : Safe home s ∧ Visible s := by
  induction run with
  | start => constructor <;> constructor <;> simp [initial, Gate.valid]
  | next _ m ih => exact ⟨safe_step ih.1 m, visible_step ih.1 ih.2 m⟩

inductive Access (home : CPU) (s : State) : CPU → Nat → Prop where
  | direct (held : home ∈ s.gate.holders) :
      Access home s home (max s.homeSeen s.gate.seen)
  | localRun (active : s.localActive = true) : Access home s home s.homeSeen
  | remote {c} (held : c ∈ s.gate.holders) (active : s.visiting = true) :
      Access home s c s.remoteSeen

theorem exclusive_access (run : Reachable home s) {a b x y}
    (first : Access home s a x) (second : Access home s b y) : a = b := by
  have ok := (invariant run).1
  have ex := ok.exclusive
  cases first <;> cases second <;> first | rfl | apply Gate.exclusive ok.gate <;> assumption | grind

theorem sees_latest (run : Reachable home s) {c stamp}
    (use : Access home s c stamp) : s.latest ≤ stamp := by
  obtain ⟨ok, v⟩ := invariant run
  cases use with
  | localRun active => exact v.localReads active
  | remote _ active => exact v.remoteReads active
  | direct held =>
    have busy : s.gate.word ≠ .free := by
      rcases ok.gate with ⟨_, empty⟩ | ⟨busy, _⟩
      · simp [empty] at held
      · exact busy
    simpa [Gate.credit, busy] using v.directPath

/-- From reservation until entry, another local CAS cannot succeed.
Even if the owner releases LOCAL first, it cannot set it again. -/
theorem priority (run : Reachable home s) (pending : s.waiting = true)
    (m : Step home s u) :
    (u.waiting = true ∨ u.visiting = true) ∧
    (s.localActive = false → u.localActive = false) := by
  have flag := (invariant run).1.remoteFlag
  have phase := (invariant run).1.phase pending
  cases m <;> simp_all [localRelease, directWrite]

/-- Ranks of the only blocking calls. A local callback never waits on the
shared lock. Contenders can wait for its holder, who can wait for LOCAL. -/
def rank (home : CPU) (s : State) (c : CPU) :=
  if c = home ∧ s.localActive = true then 0 else if c ∈ s.gate.holders then 1 else 2

inductive Wait (home : CPU) (s : State) : CPU → CPU → Prop where
  | shared {c owner} (contender : c ∉ s.gate.holders)
      (serial : c = home → s.localActive = false) (held : owner ∈ s.gate.holders) :
      Wait home s c owner
  | lane {owner} (held : owner ∈ s.gate.holders) (pending : s.waiting = true)
      (busy : s.localActive = true) : Wait home s owner home

theorem wait_decreases (run : Reachable home s) {a b} (w : Wait home s a b) :
    rank home s b < rank home s a := by
  have serial := (invariant run).1.serial
  cases w <;> unfold rank <;> grind

inductive Chain (home : CPU) (s : State) : CPU → CPU → Prop where
  | edge {a b} : Wait home s a b → Chain home s a b
  | more {a b c} : Chain home s a b → Wait home s b c → Chain home s a c

theorem no_wait_cycle (run : Reachable home s) {c} : ¬ Chain home s c c := by
  have shorter {a b} (path : Chain home s a b) : rank home s b < rank home s a := by
    induction path with
    | edge w => exact wait_decreases run w
    | more _ w ih => exact Nat.lt_trans (wait_decreases run w) ih
  exact fun cycle => Nat.lt_irrefl _ (shorter cycle)

namespace Example

-- CPU 0 rotates locally. CPU 1 wins a slow swap and waits for CPU 0.
-- A third contender can mark LOCK contended while CPU 1 is waiting.
def rotating : State := { initial with localBit := true, localActive := true }
def held : State := { rotating with gate := rotating.gate.take 1 true }
def reserved : State := { held with remoteBit := true, waiting := true }
def released := localRelease reserved
def borrowed : State :=
  { released with waiting := false, visiting := true, remoteSeen := laneAcquire released }

theorem released_reachable : Reachable 0 released := by
  have a : Reachable 0 rotating := .next .start (.localEnter (by simp [initial]) rfl rfl)
  have b : Reachable 0 held := .next a (.acquire 1 true rfl (by decide))
  have c : Reachable 0 reserved := .next b (.reserve 1 (by decide) (by decide) rfl rfl rfl)
  have d : Reachable 0 reserved := .next c (.contend (by decide))
  exact .next d (.localLeave rfl)

theorem contested : Reachable 0 borrowed :=
  .next released_reachable (.observe rfl rfl)

-- The earlier fetch_or could not see the local write. Omitting the
-- final acquire would leave the shared-lock stamp strictly behind.
theorem final_acquire_matters :
    Reachable 0 released ∧ released.gate.seen < released.latest ∧
    Access 0 borrowed 1 borrowed.remoteSeen ∧ borrowed.remoteSeen = released.latest := by
  exact ⟨released_reachable, by decide, .remote (by decide) rfl, rfl⟩

end Example
end Locks

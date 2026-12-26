import Pipelines
import Windows

/-! One reusable request slot. Each transition is atomic at the dispatcher
lock. External computation can take arbitrarily long between issue and claim. -/
namespace Tickets
open Pipelines

inductive Phase where
  | entry | reply
  deriving DecidableEq

structure Ticket where
  slot : Nat
  generation : Nat
  step : Nat
  endpoint : Hook
  phase : Phase
  deriving DecidableEq

inductive Work where
  | forward (cursor : Cursor) (watches : List Hook)
  | unwind (result : Nat) (watches : List Hook)
  | closed

inductive Place where
  | parked
  | running (cpu : Nat)
  | waiting

structure State where
  slot : Nat
  generation : Nat
  step : Nat
  payer : Identity
  work : Work
  place : Place

def State.key (s : State) (h : Hook) (p : Phase) : Ticket :=
  ⟨s.slot, s.generation, s.step, h, p⟩

/-- Only the current head or the most recent watch gets an invocation. -/
def Work.target : Work → Option (Hook × Phase)
  | .forward c _ => c.rest.head?.map (fun h => (h, .entry))
  | .unwind _ (h :: _) => some (h, .reply)
  | _ => none

def Pending (s : State) (t : Ticket) : Prop :=
  s.place = .waiting ∧ s.work.target = some (t.endpoint, t.phase) ∧
  t = s.key t.endpoint t.phase

def Accepts (s : State) (sender : Hook) (t : Ticket) : Prop :=
  sender = t.endpoint ∧ Pending s t

/-- An invocation can only use a dispatcher-held grant while it is live. -/
def CanAccess (s : State) (sender : Hook) (t : Ticket)
    (grants : Ticket → Windows.Window → Prop) (w : Windows.Window) : Prop :=
  Accepts s sender t ∧ grants t w

/-- Validate a handler decision. A reply callback cannot forward. -/
inductive Decision : Work → Work → Prop where
  | next {c : Cursor} {h tail stack} (msg : Message) (watch : Bool)
      (head : c.rest = h :: tail) :
      Decision (.forward c stack)
        (.forward { c with seen := c.seen ++ [h], rest := tail, message := msg }
          (if watch then h :: stack else stack))
  | answer {c stack} (word : Nat) : Decision (.forward c stack) (.unwind word stack)
  | reply {old h stack} (word : Nat) : Decision (.unwind old (h :: stack)) (.unwind word stack)

def advance (s : State) (w : Work) : State :=
  { s with step := s.step + 1, work := w, place := .parked }

inductive Event where
  | schedule
  | issue
  | complete (sender : Hook) (ticket : Ticket)
  | cancel
  | route
  | finish (result : Outcome)
  | retire
  | reuse

/-- Events describe successful transitions. Rejected attempts leave state
unchanged. The scheduler cannot run a waiting continuation. -/
inductive Move (s : State) : Event → State → Prop where
  | resume (cpu : Nat) (idle : s.place = .parked) (live : s.work ≠ .closed) :
      Move s .schedule { s with place := .running cpu }
  | pause {cpu} (running : s.place = .running cpu) :
      Move s .schedule { s with place := .parked }
  | issue {cpu h p} (running : s.place = .running cpu) (target : s.work.target = some (h,p)) :
      Move s .issue { s with place := .waiting }
  | complete {sender t w} (ok : Accepts s sender t) (decision : Decision s.work w) :
      Move s (.complete sender t) (advance s w)
  | cancel (live : s.work ≠ .closed) : Move s .cancel (advance s .closed)
  | route {cpu c stack outputs q} (running : s.place = .running cpu)
      (current : s.work = .forward c stack) (port : Output) (msg : Message)
      (done : c.rest = []) (router : c.env.endpoint c.protocol = .router outputs)
      (configured : outputs port = some q) :
      Move s .route (advance s (.forward { c with
        protocol := q, message := msg
        past := c.past ++ [⟨c.protocol, c.seen, port⟩], seen := [], rest := c.env.hooks q } stack))
  | finish {cpu c stack out} (running : s.place = .running cpu)
      (current : s.work = .forward c stack) (done : c.rest = [])
      (owner : Finish c out) (word : Nat) :
      Move s (.finish out) (advance s (.unwind word stack))
  | retire {cpu word} (running : s.place = .running cpu)
      (done : s.work = .unwind word []) : Move s .retire (advance s .closed)
  | reuse (closed : s.work = .closed) (who : Identity) (env : Environment)
      (p : Protocol) (m : Message) :
      Move s .reuse ⟨s.slot, s.generation + 1, 0, who, .forward (enter who env p m) [], .parked⟩

inductive Later (s : State) : State → Prop where
  | now : Later s s
  | more {u v e} : Later s u → Move u e v → Later s v

variable {s u v : State} {t : Ticket} {sender : Hook} {e : Event}

theorem ownership (m : Move s (.complete sender t) u) :
    sender = t.endpoint ∧ s.work.target = some (sender, t.phase) ∧
    t.slot = s.slot ∧ t.generation = s.generation ∧ t.step = s.step := by
  cases m with
  | complete ok _ =>
    obtain ⟨rfl, _, target, key⟩ := ok
    exact ⟨rfl, target, congrArg Ticket.slot key, congrArg Ticket.generation key,
      congrArg Ticket.step key⟩

def Expired (t : Ticket) (s : State) : Prop :=
  t.generation < s.generation ∨ (t.generation = s.generation ∧ t.step < s.step)

theorem stays_expired (old : Expired t s) (run : Later s u) : Expired t u := by
  induction run with
  | now => exact old
  | more _ move ih =>
    unfold Expired at *
    cases move <;> simp only [advance] <;> omega

theorem expired_denied (old : Expired t s) :
    ¬ Pending s t := by
  rintro ⟨_, _, key⟩
  have g : t.generation = s.generation := congrArg Ticket.generation key
  have n : t.step = s.step := congrArg Ticket.step key
  unfold Expired at old
  omega

theorem single_use (won : Move s (.complete sender t) u) (run : Later u v) :
    ¬ Pending v t := by
  obtain ⟨_, _, _, g, n⟩ := ownership won
  apply expired_denied
  apply stays_expired _ run
  cases won
  exact Or.inr ⟨g, by simp [advance, n]⟩

theorem cancelled (live : Pending s t) (stop : Move s .cancel u) (run : Later u v) :
    ¬ Pending v t := by
  apply expired_denied
  apply stays_expired _ run
  cases stop
  have n : t.step = s.step := congrArg Ticket.step live.2.2
  exact Or.inr ⟨congrArg Ticket.generation live.2.2, by simp [advance, n]⟩

theorem no_late_use (denied : ¬ Pending s t) :
    (∀ sender u, ¬ Move s (.complete sender t) u) ∧
    (∀ sender grants w, ¬ CanAccess s sender t grants w) := by
  constructor
  · intro sender u m
    cases m with
    | complete ok _ => exact denied ok.2
  · exact fun _ _ _ use => denied use.1.2

/-- Cancellation and completion compete for one invocation. A later cancel
may still stop the *next* invocation of the same request. -/
theorem race (pending : Pending s t)
    (winner : Move s .cancel u ∨ Move s (.complete sender t) u)
    (run : Later u v) : ¬ Pending v t := by
  cases winner with
  | inl stop => exact cancelled pending stop run
  | inr won => exact single_use won run

def Returning : Work → Prop
  | .forward .. => False
  | _ => True

theorem Decision.returning {w w' : Work} (m : Decision w w') (r : Returning w) :
    Returning w' := by
  cases m <;> simp_all [Returning]

/-- Even a cancellation during reply processing cannot undo a recorded
effect. Once unwinding or closed, this generation can never forward again. -/
theorem no_return_to_forward (r : Returning s.work) (run : Later s u) :
    s.generation < u.generation ∨ (s.generation = u.generation ∧ Returning u.work) := by
  induction run with
  | now => exact .inr ⟨rfl, r⟩
  | @more a b event _ move ih =>
    cases move with
    | complete _ d => exact ih.imp_right fun h => ⟨h.1, d.returning h.2⟩
    | route _ current _ _ _ _ _ => simp [current, Returning] at ih; exact .inl ih
    | reuse _ _ _ _ _ => simp only; omega
    | _ => simp_all [advance, Returning] <;> omega

theorem no_replay {out out' : Outcome} {z : State}
    (first : Move s .cancel u ∨ Move s (.finish out) u)
    (run : Later u v) (second : Move v (.finish out') z) :
    s.generation < v.generation := by
  have closed : Returning u.work ∧ s.generation = u.generation := by
    rcases first with m | m <;> cases m <;> exact ⟨trivial, rfl⟩
  have h := no_return_to_forward closed.1 run
  cases second with
  | finish _ current _ _ _ =>
    rw [closed.2]
    simp [current, Returning] at h
    exact h

/-- A scheduling interruption can change CPU ownership only. -/
inductive Scheduling (s : State) : State → Prop where
  | now : Scheduling s s
  | more {a b} : Scheduling s a → Move a .schedule b → Scheduling s b

theorem saved_continuation (run : Scheduling s u) :
    u = { s with place := u.place } := by
  induction run with
  | now => rfl
  | more _ m ih =>
    cases m with
    | resume cpu _ _ => exact congrArg (fun x : State => { x with place := .running cpu }) ih
    | pause _ => exact congrArg (fun x : State => { x with place := .parked }) ih

theorem migrate {cpu : Nat} (running : s.place = .running cpu)
    (live : s.work ≠ .closed) (other : Nat) :
    Scheduling s { s with place := .running other } :=
  .more (.more .now (.pause running)) (.resume other rfl live)

/-- Tie arbitrary schedules and EL0 decisions back to the dispatch proof.
A fresh generation enters a distinct request and is outside this trace. -/
inductive RequestRun (who : Identity) (env : Environment) (p : Protocol) : State → Prop where
  | start (slot generation msg) :
      RequestRun who env p ⟨slot, generation, 0, who, .forward (enter who env p msg) [], .parked⟩
  | more {a b event} : RequestRun who env p a → Move a event b → event ≠ .reuse →
      RequestRun who env p b

variable {who : Identity} {env ancestor : Environment} {p : Protocol}

def Valid (who : Identity) (env : Environment) (p : Protocol) : Work → Prop
  | .forward c _ => Reachable who env p c
  | _ => True

theorem Decision.valid {w w' : Work} (d : Decision w w') (h : Valid who env p w) :
    Valid who env p w' := by
  cases d with
  | next msg _ head => exact Reachable.advance h (.next msg head)
  | _ => trivial

theorem scheduled_safe (run : RequestRun who env p s) :
    s.payer = who ∧ Valid who env p s.work := by
  induction run with
  | start => exact ⟨rfl, .beginCall _⟩
  | more _ move same ih =>
    cases move with
    | complete _ d => exact ⟨ih.1, d.valid ih.2⟩
    | route _ current port msg done router configured =>
      rw [current] at ih
      exact ⟨ih.1, Reachable.advance ih.2 (.route port msg done router configured)⟩
    | reuse _ _ _ _ _ => exact absurd rfl same
    | _ => exact ⟨ih.1, by first | exact ih.2 | trivial⟩

theorem scheduled_commit_safe {actor r msg}
    (d : Descendant ancestor env) (run : RequestRun who env p s)
    (m : Move s (.finish (.effect actor r msg)) u) :
    actor = who ∧ s.payer = who ∧ env.permits r msg ∧ ancestor.permits r msg := by
  obtain ⟨payer, valid⟩ := scheduled_safe run
  cases m with
  | finish _ current _ out _ =>
    rw [current] at valid
    have safe := commit_safe d valid out
    exact ⟨safe.1, payer, safe.2.1, safe.2.2.1⟩

/-- The next successful transition of a waiting slot has only two possible
winners. There is no fairness assumption that either ever occurs. -/
theorem waiting_exclusive (pending : Pending s t) (m : Move s e u) :
    e = .cancel ∨ e = .complete t.endpoint t := by
  obtain ⟨waiting, target, key⟩ := pending
  cases m with
  | cancel _ => exact .inl rfl
  | complete ok _ =>
    obtain ⟨rfl, _, target', key'⟩ := ok
    rw [target] at target'
    obtain ⟨endpoint, phase⟩ := Prod.mk.inj (Option.some.inj target')
    right
    congr 1
    · exact endpoint.symm
    · exact key'.trans (by rw [← endpoint, ← phase]; exact key.symm)
  | reuse closed _ _ _ _ => simp [closed, Work.target] at target
  | _ => simp_all

namespace Example
open Pipelines.Example

-- A migrated request reaches the cache. Both competing operations are
-- possible from the very same state, including a watch on the forward.
def start : State := ⟨3, 8, 0, 42, .forward (enter 42 child 1 2) [], .parked⟩
def waiting : State := { start with place := .waiting }
def cache : Ticket := waiting.key 11 .entry

theorem contest :
    RequestRun 42 child 1 waiting ∧ Pending waiting cache ∧
    (∃ u, Move waiting (.complete 11 cache) u) ∧
    Move waiting .cancel (advance waiting .closed) := by
  have a : RequestRun 42 child 1 start := .start 3 8 2
  have b := a.more (.resume 0 rfl (by simp [start])) (by simp)
  have c := b.more (.pause rfl) (by simp)
  have d := c.more (.resume 1 rfl (by simp [start])) (by simp)
  have pending : Pending waiting cache := ⟨rfl, rfl, rfl⟩
  exact ⟨d.more (.issue (h := 11) (p := .entry) rfl rfl) (by simp), pending,
    ⟨_, .complete ⟨rfl, pending⟩ (.next 1 true rfl)⟩, .cancel (by simp [waiting, start])⟩

end Example
end Tickets

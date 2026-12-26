/-!
Single-forward dispatch from docs/process-pipelines.md, sections 1–6 and 9.

A Message identifies a complete operation including its arguments. A handler
can choose any replacement. The kernel records visits (ghost state) so that
a proof can distinguish a legitimate traversal from a jump to the same owner.
-/
namespace Pipelines

abbrev Protocol := Nat
abbrev Hook := Nat
abbrev Output := Nat
abbrev Resource := Nat
abbrev Message := Nat
abbrev Identity := Nat

inductive Endpoint where
  | unhandled
  | router (outputs : Output → Option Protocol)
  | owner (resource : Resource)

structure Environment where
  hooks : Protocol → List Hook
  endpoint : Protocol → Endpoint
  permits : Resource → Message → Prop

/-- Overapproximate installation by allowing arbitrary extra hooks. -/
def spawn (parent : Environment) (extra : Protocol → List Hook)
    (mask : Resource → Message → Prop) : Environment where
  hooks p := extra p ++ parent.hooks p
  endpoint := parent.endpoint
  permits r m := parent.permits r m ∧ mask r m

inductive Descendant (ancestor : Environment) : Environment → Prop where
  | self : Descendant ancestor ancestor
  | child {parent extra mask} : Descendant ancestor parent →
      Descendant ancestor (spawn parent extra mask)

def Crossed (ancestor : Environment) (p : Protocol) (visits : List Hook) : Prop :=
  ∃ added, visits = added ++ ancestor.hooks p

structure Inherits (ancestor child : Environment) : Prop where
  suffix : ∀ p, Crossed ancestor p (child.hooks p)
  fixed : child.endpoint = ancestor.endpoint
  restricted : ∀ r m, child.permits r m → ancestor.permits r m

theorem inherits {a e : Environment} (d : Descendant a e) : Inherits a e := by
  induction d with
  | self => exact ⟨fun _ => ⟨[], rfl⟩, rfl, fun _ _ h => h⟩
  | @child parent extra mask _ ih =>
    refine ⟨?_, ih.fixed, fun r m h => ih.restricted r m h.1⟩
    intro p
    obtain ⟨added, eq⟩ := ih.suffix p
    exact ⟨extra p ++ added, by simp [spawn, eq, List.append_assoc]⟩

structure Segment where
  protocol : Protocol
  visits : List Hook
  port : Output

/-- Check the recorded trace against the *ancestor's* routing table. -/
inductive Follows (a : Environment) (entry : Protocol) :
    List Segment → Protocol → Prop where
  | start : Follows a entry [] entry
  | hop {past p visits port outputs q} :
      Follows a entry past p → Crossed a p visits →
      a.endpoint p = .router outputs → outputs port = some q →
      Follows a entry (past ++ [⟨p, visits, port⟩]) q

structure Cursor where
  origin : Identity
  env : Environment
  protocol : Protocol
  past : List Segment
  seen : List Hook
  rest : List Hook
  message : Message

def enter (who : Identity) (e : Environment) (p : Protocol) (m : Message) : Cursor :=
  ⟨who, e, p, [], [], e.hooks p, m⟩

/-- The replacement message is unconstrained, even for translations. -/
inductive Step (s : Cursor) : Cursor → Prop where
  | next {h tail} (replacement : Message) (head : s.rest = h :: tail) :
      Step s { s with seen := s.seen ++ [h], rest := tail, message := replacement }
  | route {outputs q} (port : Output) (replacement : Message)
      (endOfChain : s.rest = []) (router : s.env.endpoint s.protocol = .router outputs)
      (configured : outputs port = some q) :
      Step s { s with
        protocol := q, message := replacement
        past := s.past ++ [⟨s.protocol, s.seen, port⟩], seen := [], rest := s.env.hooks q }

inductive Reachable (who : Identity) (e : Environment) (entry : Protocol) : Cursor → Prop where
  | beginCall (m) : Reachable who e entry (enter who e entry m)
  | advance {s t} : Reachable who e entry s → Step s t → Reachable who e entry t

structure Invariant (a : Environment) (who : Identity) (e : Environment)
    (entry : Protocol) (s : Cursor) : Prop where
  identity : s.origin = who
  snapshot : s.env = e
  path : Follows a entry s.past s.protocol
  cursor : s.seen ++ s.rest = e.hooks s.protocol

variable {a e : Environment} {who : Identity} {entry : Protocol} {s : Cursor}

theorem Invariant.crossed (inv : Invariant a who e entry s) (d : Descendant a e)
    (done : s.rest = []) : Crossed a s.protocol s.seen := by
  have eq : s.seen = e.hooks s.protocol := by simpa [done] using inv.cursor
  rw [eq]
  exact (inherits d).suffix _

theorem dispatch_safe (d : Descendant a e) (run : Reachable who e entry s) :
    Invariant a who e entry s := by
  induction run with
  | beginCall => exact ⟨rfl, rfl, .start, rfl⟩
  | @advance s t _ step ih =>
    cases step with
    | next replacement head =>
      refine ⟨ih.identity, ih.snapshot, ih.path, ?_⟩
      simpa [head, List.append_assoc] using ih.cursor
    | route port replacement done router configured =>
      rw [ih.snapshot, (inherits d).fixed] at router
      exact ⟨ih.identity, ih.snapshot,
        .hop ih.path (ih.crossed d done) router configured,
        by simp [ih.snapshot]⟩

/-- Replies are untrusted words. Only the owner can emit an effect. -/
inductive Outcome where
  | answer (word : Nat)
  | effect (origin : Identity) (resource : Resource) (operation : Message)

inductive Finish (s : Cursor) : Outcome → Prop where
  | answer (word) : Finish s (.answer word)
  | commit {r} (done : s.rest = []) (owner : s.env.endpoint s.protocol = .owner r)
      (allowed : s.env.permits r s.message) :
      Finish s (.effect s.origin r s.message)

/-- For any ancestor and any finite execution, a committed effect preserves
the requester, satisfies the ancestor's authority on the final operation,
and traverses every inherited suffix on a configured path to that owner. -/
theorem commit_safe {actor : Identity} {r : Resource} {m : Message}
    (d : Descendant a e) (run : Reachable who e entry s)
    (out : Finish s (.effect actor r m)) :
    actor = who ∧ e.permits r m ∧ a.permits r m ∧
    Follows a entry s.past s.protocol ∧ Crossed a s.protocol s.seen ∧
    a.endpoint s.protocol = .owner r := by
  have inv := dispatch_safe d run
  cases out with
  | commit done owner allowed =>
    rw [inv.snapshot] at allowed
    rw [inv.snapshot, (inherits d).fixed] at owner
    exact ⟨inv.identity, allowed, (inherits d).restricted _ _ allowed,
      inv.path, inv.crossed d done, owner⟩

namespace Example

-- The dispatcher routes protocol 0 to protocol 1. A child adds a cache
-- before its parent's namespace hook. The owner accepts only reads.
def parent : Environment where
  hooks p := if p = 1 then [10] else []
  endpoint p := if p = 0 then .router (fun port => if port = 0 then some 1 else none)
                else .owner 7
  permits r m := r = 7 ∧ m = 1

def child := spawn parent (fun p => if p = 1 then [11] else []) (fun _ _ => True)

theorem read_possible :
    ∃ t, Reachable 42 child 0 t ∧ Finish t (.effect 42 7 1) ∧ t.seen = [11, 10] := by
  have start : Reachable 42 child 0 (enter 42 child 0 99) := .beginCall _
  have files := start.advance (.route (q := 1) 0 2 rfl rfl rfl)
  have cache := files.advance (.next 1 rfl)
  have ns := cache.advance (.next 1 rfl)
  exact ⟨_, ns, .commit rfl rfl ⟨⟨rfl, rfl⟩, trivial⟩, rfl⟩

-- An arbitrary successful reply is possible, but no strategy (including
-- rewriting a read into a write) can commit operation 2.
theorem synthetic_success :
    ∃ t, Reachable 42 child 0 t ∧ t.rest = [11, 10] ∧ Finish t (.answer 0) := by
  have start : Reachable 42 child 0 (enter 42 child 0 2) := .beginCall _
  exact ⟨_, start.advance (.route (q := 1) 0 2 rfl rfl rfl), rfl, .answer _⟩

theorem write_impossible (run : Reachable 42 child 0 s) :
    ¬ Finish s (.effect 42 7 2) := by
  intro out
  have d : Descendant parent child := .child .self
  have allowed := (commit_safe d run out).2.2.1
  exact (by decide : (2 : Nat) ≠ 1) allowed.2

end Example
end Pipelines

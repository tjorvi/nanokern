import Std

/-! Memory windows from §2 of the pipeline proposal. Addresses are mathematical
naturals. The exclusive limit is a parameter of the address space. -/
namespace Windows

structure Window where
  owner : Nat
  base : Nat
  length : Nat
  permits : Nat → Prop

def Access (w : Window) (owner address permission : Nat) : Prop :=
  owner = w.owner ∧ w.base ≤ address ∧ address < w.base + w.length ∧ w.permits permission

/-- A validated narrowing. Owner and base are computed by the dispatcher.
The two size checks match the subtraction-based ABI contract. -/
inductive Narrow : Window → Window → Prop where
  | make (w : Window) (offset length : Nat) (rights : Nat → Prop)
      (start : offset ≤ w.length) (fits : length ≤ w.length - offset)
      (subset : ∀ p, rights p → w.permits p) :
      Narrow w ⟨w.owner, w.base + offset, length, rights⟩

inductive Derived (root : Window) : Window → Prop where
  | rootGrant : Derived root root
  | step {w next} : Derived root w → Narrow w next → Derived root next

theorem containment {root w : Window} (h : Derived root w) :
    w.owner = root.owner ∧ root.base ≤ w.base ∧
    w.base + w.length ≤ root.base + root.length ∧
    (∀ p, w.permits p → root.permits p) := by
  induction h with
  | rootGrant => exact ⟨rfl, Nat.le_refl _, Nat.le_refl _, fun _ hp => hp⟩
  | step _ n ih =>
    obtain ⟨owner, lower, upper, rights⟩ := ih
    cases n with
    | make _ _ _ start fits subset =>
      exact ⟨owner, by simp only; omega, by simp only; omega, fun p hp => rights p (subset p hp)⟩

theorem access_confined {root w : Window} {owner address permission limit : Nat}
    (grant : Derived root w) (valid : root.base + root.length ≤ limit)
    (use : Access w owner address permission) :
    Access root owner address permission ∧ address < limit := by
  obtain ⟨same, lower, upper, rights⟩ := containment grant
  obtain ⟨who, lo, hi, allowed⟩ := use
  exact ⟨⟨who.trans same, Nat.le_trans lower lo, Nat.lt_of_lt_of_le hi upper, rights _ allowed⟩,
    Nat.lt_of_lt_of_le hi (Nat.le_trans upper valid)⟩

end Windows

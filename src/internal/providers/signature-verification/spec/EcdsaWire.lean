import Std

set_option exponentiation.threshold 1024
set_option maxRecDepth 1024

namespace Abc.SignatureVerification.EcdsaWire

/-! SEC 1 §§2.3.3–2.3.4 point octets and FIPS 186-5 §6.4 scalar inputs.
The supported domain constants come from NIST SP 800-186 §§3.2.1.3–5 and
SEC 2 §2.4.1. A finite affine point is represented by its canonical coordinates. -/

abbrev Octet := Fin 256

private def fromLE : List Octet → Nat
  | [] => 0
  | digit :: rest => digit.val + 256 * fromLE rest

private def toLE : Nat → Nat → List Octet
  | 0, _ => []
  | width + 1, value => ⟨value % 256, Nat.mod_lt _ (by decide)⟩ :: toLE width (value / 256)

private theorem toLE_length (width value : Nat) : (toLE width value).length = width := by
  induction width generalizing value with
  | zero => rfl
  | succ width ih => simp [toLE, ih]

private theorem fromLE_bound (wire : List Octet) : fromLE wire < 256 ^ wire.length := by
  induction wire with
  | nil => decide
  | cons digit rest ih =>
    have hd : digit.val < 256 := digit.isLt
    simp only [fromLE, List.length_cons, Nat.pow_succ]
    omega

private theorem fromLE_toLE {width value : Nat} (h : value < 256 ^ width) :
    fromLE (toLE width value) = value := by
  induction width generalizing value with
  | zero => simp [fromLE, toLE]; simp at h; omega
  | succ width ih =>
    have hdiv : value / 256 < 256 ^ width :=
      (Nat.div_lt_iff_lt_mul (by decide)).mpr (by simpa only [Nat.pow_succ] using h)
    simp only [toLE, fromLE, ih hdiv, Nat.mod_add_div]

private theorem toLE_fromLE (wire : List Octet) : toLE wire.length (fromLE wire) = wire := by
  induction wire with
  | nil => rfl
  | cons digit rest ih =>
    have hd := digit.isLt
    have hdiv : (digit.val + 256 * fromLE rest) / 256 = fromLE rest := by
      rw [Nat.add_mul_div_left _ _ (by decide), Nat.div_eq_of_lt hd, Nat.zero_add]
    have hmod : (digit.val + 256 * fromLE rest) % 256 = digit.val := by
      rw [Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hd]
    simp only [List.length_cons, toLE, fromLE, hdiv, ih]
    exact congrArg (· :: rest) (Fin.ext hmod)

def readBE (wire : List Octet) : Nat := fromLE wire.reverse

def writeBE (width value : Nat) : List Octet := (toLE width value).reverse

@[simp] theorem writeBE_length (width value : Nat) : (writeBE width value).length = width := by
  simp [writeBE, toLE_length]

theorem readBE_bound (wire : List Octet) : readBE wire < 256 ^ wire.length := by
  simpa only [readBE, List.length_reverse] using fromLE_bound wire.reverse

theorem readBE_writeBE {width value : Nat} (h : value < 256 ^ width) :
    readBE (writeBE width value) = value := by
  simp only [readBE, writeBE, List.reverse_reverse, fromLE_toLE h]

theorem writeBE_readBE (wire : List Octet) : writeBE wire.length (readBE wire) = wire := by
  simpa only [readBE, writeBE, List.length_reverse, List.reverse_reverse] using
    congrArg List.reverse (toLE_fromLE wire.reverse)

def encodePair (width : Nat) (pair : Nat × Nat) : List Octet :=
  writeBE width pair.1 ++ writeBE width pair.2

def decodePair (width : Nat) (wire : List Octet) : Option (Nat × Nat) :=
  if wire.length = width + width
  then some (readBE (wire.take width), readBE (wire.drop width))
  else none

@[simp] theorem encodePair_length (width : Nat) (pair : Nat × Nat) :
    (encodePair width pair).length = width + width := by
  simp [encodePair]

/-- Every accepted pair has a unique fixed-width encoding, with no reduction or truncation. -/
theorem decodePair_iff {width : Nat} {wire : List Octet} {pair : Nat × Nat} :
    decodePair width wire = some pair ↔
      wire = encodePair width pair ∧ pair.1 < 256 ^ width ∧ pair.2 < 256 ^ width := by
  constructor
  · intro h
    by_cases hlen : wire.length = width + width
    · simp only [decodePair, hlen, if_true, Option.some.injEq] at h
      subst pair
      have ht : (wire.take width).length = width := by rw [List.length_take, hlen]; omega
      have hd : (wire.drop width).length = width := by rw [List.length_drop, hlen]; omega
      refine ⟨?_, ?_, ?_⟩
      · unfold encodePair
        dsimp only
        have hw₁ : writeBE width (readBE (wire.take width)) = wire.take width := by
          simpa only [ht] using writeBE_readBE (wire.take width)
        have hw₂ : writeBE width (readBE (wire.drop width)) = wire.drop width := by
          simpa only [hd] using writeBE_readBE (wire.drop width)
        rw [hw₁, hw₂, List.take_append_drop]
      · simpa only [ht] using readBE_bound (wire.take width)
      · simpa only [hd] using readBE_bound (wire.drop width)
    · simp [decodePair, hlen] at h
  · rintro ⟨rfl, left, right⟩
    rw [decodePair, encodePair_length, if_pos rfl]
    unfold encodePair
    have ht : (writeBE width pair.1 ++ writeBE width pair.2).take width = writeBE width pair.1 := by
      simpa only [writeBE_length] using (List.take_left
        (l₁ := writeBE width pair.1) (l₂ := writeBE width pair.2))
    have hd : (writeBE width pair.1 ++ writeBE width pair.2).drop width = writeBE width pair.2 := by
      simpa only [writeBE_length] using (List.drop_left
        (l₁ := writeBE width pair.1) (l₂ := writeBE width pair.2))
    rw [ht, hd, readBE_writeBE left, readBE_writeBE right]

inductive Curve where
  | p256 | p384 | p521 | secp256k1
  deriving DecidableEq

def Curve.width : Curve → Nat
  | .p256 | .secp256k1 => 32
  | .p384 => 48
  | .p521 => 66

def Curve.prime : Curve → Nat
  | .p256 => 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
  | .p384 => 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff
  | .p521 => 2 ^ 521 - 1
  | .secp256k1 => 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f

def Curve.a : Curve → Nat
  | .secp256k1 => 0
  | curve => curve.prime - 3

def Curve.b : Curve → Nat
  | .p256 => 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
  | .p384 => 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
  | .p521 => 0x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
  | .secp256k1 => 7

def Curve.order : Curve → Nat
  | .p256 => 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
  | .p384 => 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
  | .p521 => 0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
  | .secp256k1 => 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

theorem prime_fits (curve : Curve) : curve.prime < 256 ^ curve.width := by
  cases curve <;> decide

theorem order_fits (curve : Curve) : curve.order < 256 ^ curve.width := by
  cases curve <;> decide

def OnCurve (curve : Curve) (pair : Nat × Nat) : Prop :=
  let (x, y) := pair
  x < curve.prime ∧ y < curve.prime ∧
    y ^ 2 % curve.prime = (x ^ 3 + curve.a * x + curve.b) % curve.prime

instance (curve : Curve) (pair : Nat × Nat) : Decidable (OnCurve curve pair) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _))

def ScalarsInRange (curve : Curve) (pair : Nat × Nat) : Prop :=
  0 < pair.1 ∧ pair.1 < curve.order ∧ 0 < pair.2 ∧ pair.2 < curve.order

instance (curve : Curve) (pair : Nat × Nat) : Decidable (ScalarsInRange curve pair) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _))

def encodePoint (curve : Curve) (pair : Nat × Nat) : List Octet :=
  (4 : Octet) :: encodePair curve.width pair

def decodePoint (curve : Curve) : List Octet → Option (Nat × Nat)
  | [] => none
  | tag :: body =>
    if tag = (4 : Octet)
    then (decodePair curve.width body).filter (fun point => decide (OnCurve curve point))
    else none

def decodeSignature (curve : Curve) (wire : List Octet) : Option (Nat × Nat) :=
  (decodePair curve.width wire).filter (fun pair => decide (ScalarsInRange curve pair))

private theorem filter_accepts {α : Type} {candidate : Option α} {value : α} {check : α → Prop}
    [∀ input, Decidable (check input)] :
    (candidate.filter (fun input => decide (check input)) = some value) ↔
      candidate = some value ∧ check value := by
  cases candidate with
  | none => simp
  | some input =>
    by_cases h : check input
    · simp only [Option.filter_some, decide_eq_true h, if_true, Option.some.injEq]
      constructor
      · intro hval
        subst value
        exact ⟨rfl, h⟩
      · exact And.left
    · simp only [Option.filter_some, decide_eq_false h, if_false, reduceCtorEq, Option.some.injEq,
        false_iff]
      rintro ⟨rfl, hv⟩
      exact h hv

/-- Only uncompressed SEC 1 encodings of finite canonical on-curve points are admitted. -/
theorem decodePoint_iff {curve : Curve} {wire : List Octet} {point : Nat × Nat} :
    decodePoint curve wire = some point ↔ wire = encodePoint curve point ∧ OnCurve curve point := by
  cases wire with
  | nil => simp [decodePoint, encodePoint]
  | cons tag body =>
    by_cases h : tag = (4 : Octet)
    · subst tag
      rw [decodePoint, if_pos rfl, filter_accepts, decodePair_iff]
      simp only [encodePoint, List.cons.injEq, true_and]
      constructor
      · rintro ⟨⟨rfl, _, _⟩, onCurve⟩
        exact ⟨rfl, onCurve⟩
      · rintro ⟨rfl, onCurve⟩
        have hx : point.1 < curve.prime := onCurve.1
        have hy : point.2 < curve.prime := onCurve.2.1
        exact ⟨⟨rfl, Nat.lt_trans hx (prime_fits curve), Nat.lt_trans hy (prime_fits curve)⟩, onCurve⟩
    · simp [decodePoint, encodePoint, h]

theorem decodePoint_prefix {curve : Curve} {tag : Octet} {body : List Octet} (h : tag ≠ 4) :
    decodePoint curve (tag :: body) = none := by
  simp [decodePoint, h]

theorem decodePoint_length {curve : Curve} {wire : List Octet} {point : Nat × Nat}
    (h : decodePoint curve wire = some point) :
    wire.length = 1 + 2 * curve.width := by
  rw [(decodePoint_iff.mp h).1]
  simp [encodePoint]
  omega

/-- Raw signatures admit exactly the canonical fixed-width scalar pairs in [1, n). -/
theorem decodeSignature_iff {curve : Curve} {wire : List Octet} {pair : Nat × Nat} :
    decodeSignature curve wire = some pair ↔
      wire = encodePair curve.width pair ∧ ScalarsInRange curve pair := by
  rw [decodeSignature, filter_accepts, decodePair_iff]
  constructor
  · rintro ⟨⟨rfl, _, _⟩, scalars⟩
    exact ⟨rfl, scalars⟩
  · rintro ⟨rfl, scalars⟩
    exact ⟨⟨rfl, Nat.lt_trans scalars.2.1 (order_fits curve),
      Nat.lt_trans scalars.2.2.2 (order_fits curve)⟩, scalars⟩

theorem decodeSignature_length {curve : Curve} {wire : List Octet} {pair : Nat × Nat}
    (h : decodeSignature curve wire = some pair) :
    wire.length = 2 * curve.width := by
  rw [(decodeSignature_iff.mp h).1, encodePair_length]
  omega

def complementS (curve : Curve) (pair : Nat × Nat) : Nat × Nat :=
  (pair.1, curve.order - pair.2)

/-- The wire and scalar checks admit both values s and n - s. -/
theorem decodeSignature_complement {curve : Curve} {wire : List Octet} {pair : Nat × Nat}
    (h : decodeSignature curve wire = some pair) :
    decodeSignature curve (encodePair curve.width (complementS curve pair)) =
      some (complementS curve pair) := by
  obtain ⟨rfl, hr, hrn, hs, hsn⟩ := decodeSignature_iff.mp h
  apply decodeSignature_iff.mpr
  refine ⟨rfl, hr, hrn, ?_, ?_⟩
  · show 0 < curve.order - pair.2
    omega
  · show curve.order - pair.2 < curve.order
    omega

theorem complementS_involution {curve : Curve} {pair : Nat × Nat} (h : ScalarsInRange curve pair) :
    complementS curve (complementS curve pair) = pair := by
  change (pair.1, curve.order - (curve.order - pair.2)) = pair
  rcases pair with ⟨r, s⟩
  have hs := h.2.2.2
  congr 1
  simp only at hs ⊢
  omega

/-- The 66-octet P-521 representation reserves the high seven bits of either coordinate. -/
theorem p521_coordinate_bounds {wire : List Octet} {point : Nat × Nat}
    (h : decodePoint .p521 wire = some point) :
    point.1 < 2 ^ 521 ∧ point.2 < 2 ^ 521 := by
  have onCurve := (decodePoint_iff.mp h).2
  have hprime : Curve.p521.prime < 2 ^ 521 := by decide
  exact ⟨Nat.lt_trans onCurve.1 hprime, Nat.lt_trans onCurve.2.1 hprime⟩

/-- Both admitted P-521 scalars also fit in 521 bits. -/
theorem p521_scalar_bounds {wire : List Octet} {pair : Nat × Nat}
    (h : decodeSignature .p521 wire = some pair) :
    pair.1 < 2 ^ 521 ∧ pair.2 < 2 ^ 521 := by
  have valid := (decodeSignature_iff.mp h).2
  have horder : Curve.p521.order < 2 ^ 521 := by decide
  exact ⟨Nat.lt_trans valid.2.1 horder, Nat.lt_trans valid.2.2.2 horder⟩

#print axioms decodePair_iff
#print axioms decodePoint_iff
#print axioms decodePoint_prefix
#print axioms decodePoint_length
#print axioms decodeSignature_iff
#print axioms decodeSignature_length
#print axioms decodeSignature_complement
#print axioms complementS_involution
#print axioms p521_coordinate_bounds
#print axioms p521_scalar_bounds

end Abc.SignatureVerification.EcdsaWire

import SpongeProfiles

namespace Abc.Spec.SpongeProfiles.Frames

def readOctets (bytes : Bytes) : Nat :=
  bytes.foldl (fun acc byte => acc * 256 + byte.toNat) 0

@[simp] theorem octets_length (width value : Nat) : (octets width value).length = width := by
  simp [octets]

theorem octets_snoc (width value : Nat) :
    octets (width + 1) value = octets width (value / 256) ++ [BitVec.ofNat 8 value] := by
  unfold octets
  rw [List.ofFn_succ_last]
  congr 1
  · apply congrArg List.ofFn
    funext index
    congr 1
    have exponent : width + 1 - 1 - index.val = width - 1 - index.val + 1 := by
      have := index.isLt
      omega
    change value / 256 ^ (width + 1 - 1 - index.val) = value / 256 / 256 ^ (width - 1 - index.val)
    rw [exponent, Nat.pow_succ, Nat.div_div_eq_div_mul, Nat.mul_comm 256]
  · simp

theorem readOctets_octets {width value : Nat} (fits : value < 256 ^ width) :
    readOctets (octets width value) = value := by
  induction width generalizing value with
  | zero =>
    simp at fits
    have equals : value = 0 := by omega
    simp [equals, octets, readOctets]
  | succ width ih =>
    have prefixFits : value / 256 < 256 ^ width := by
      apply (Nat.div_lt_iff_lt_mul (by decide)).2
      simpa [Nat.pow_succ] using fits
    rw [octets_snoc]
    simp only [readOctets, List.foldl_append, List.foldl_cons, List.foldl_nil, BitVec.toNat_ofNat]
    have decoded := ih prefixFits
    unfold readOctets at decoded
    rw [decoded]
    simpa [Nat.mul_comm] using Nat.div_add_mod value 256

theorem value_fits_encodedWidth (value : Nat) : value < 256 ^ encodedWidth value := by
  by_cases zero : value = 0
  · simp [zero, encodedWidth]
  · have logBound : value.log2 < 8 * encodedWidth value := by
      unfold encodedWidth
      omega
    have fits := (Nat.log2_lt zero).1 logBound
    rw [Nat.pow_mul] at fits
    exact fits

theorem bounded_encodedWidth {value : Nat} (fits : value < 2 ^ 64) : encodedWidth value ≤ 8 := by
  by_cases zero : value = 0
  · simp [zero, encodedWidth]
  · have logBound := (Nat.log2_lt zero).2 fits
    unfold encodedWidth
    omega

def readLeft : Bytes → Option (Nat × Bytes)
  | [] => none
  | width :: rest =>
    if width.toNat ≤ rest.length then
      some (readOctets (rest.take width.toNat), rest.drop width.toNat)
    else none

theorem readLeft_encode (value : Nat) (rest : Bytes) (valid : encodedWidth value < 256) :
    readLeft (leftEncode value ++ rest) = some (value, rest) := by
  have width : (BitVec.ofNat 8 (encodedWidth value)).toNat = encodedWidth value := by
    simpa using Nat.mod_eq_of_lt valid
  simp [readLeft, leftEncode, width, readOctets_octets (value_fits_encodedWidth value)]

def readRight (bytes : Bytes) : Option (Bytes × Nat) :=
  match bytes.reverse with
  | [] => none
  | width :: rest =>
    if width.toNat ≤ rest.length then
      some ((rest.drop width.toNat).reverse, readOctets (rest.take width.toNat).reverse)
    else none

theorem readRight_encode (value : Nat) (preceding : Bytes) (valid : encodedWidth value < 256) :
    readRight (preceding ++ rightEncode value) = some (preceding, value) := by
  have width : (BitVec.ofNat 8 (encodedWidth value)).toNat = encodedWidth value := by
    simpa using Nat.mod_eq_of_lt valid
  simp [readRight, rightEncode, width, List.reverse_append, readOctets_octets (value_fits_encodedWidth value)]

def readString (bytes : Bytes) : Option (Bytes × Bytes) := do
  let (bits, rest) ← readLeft bytes
  if bits % 8 ≠ 0 ∨ rest.length < bits / 8 then none
  else some (rest.take (bits / 8), rest.drop (bits / 8))

theorem readString_encode (bytes rest : Bytes) (valid : encodedWidth (8 * bytes.length) < 256) :
    readString (encodeString bytes ++ rest) = some (bytes, rest) := by
  have size : 8 * bytes.length / 8 = bytes.length := by omega
  simp [readString, encodeString, List.append_assoc, readLeft_encode _ _ valid, size]

def tuplePayload (items : List Bytes) : Bytes :=
  (items.map encodeString).flatten

def tupleValid (items : List Bytes) : Prop :=
  ∀ item ∈ items, encodedWidth (8 * item.length) < 256

-- With valid length encodings, no byte boundary can be reassigned to another tuple item.
theorem tuple_payload_injective (a b : List Bytes) (ha : tupleValid a) (hb : tupleValid b)
    (equal : tuplePayload a = tuplePayload b) : a = b := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons x xs => simp [tuplePayload, encodeString, leftEncode] at equal
  | cons x xs ih =>
    cases b with
    | nil => simp [tuplePayload, encodeString, leftEncode] at equal
    | cons y ys =>
      have validX := ha x (by simp)
      have validY := hb y (by simp)
      change encodeString x ++ tuplePayload xs = encodeString y ++ tuplePayload ys at equal
      have parsed := congrArg readString equal
      rw [readString_encode x _ validX, readString_encode y _ validY] at parsed
      have values : x = y ∧ tuplePayload xs = tuplePayload ys := by simpa using parsed
      have tails := ih ys (fun item mem => ha item (by simp [mem]))
        (fun item mem => hb item (by simp [mem])) values.2
      simp [values.1, tails]

theorem kmac_fixed_frame_ne_xof (rate : Nat) (key message : Bytes) {length : Nat}
    (positive : 0 < length) (valid : encodedWidth (8 * length) < 256) :
    kmacFrame rate key message (8 * length) ≠ kmacFrame rate key message 0 := by
  intro equal
  have parsed := congrArg readRight equal
  unfold kmacFrame at parsed
  rw [readRight_encode _ _ valid, readRight_encode 0 _ (by decide)] at parsed
  have impossible : 8 * length = 0 := by simpa using parsed
  omega

#print axioms readLeft_encode
#print axioms readRight_encode
#print axioms tuple_payload_injective
#print axioms kmac_fixed_frame_ne_xof

end Abc.Spec.SpongeProfiles.Frames

import Std

namespace Abc.Spec.AesWrapPadding

abbrev Byte := BitVec 8

-- RFC 5649 §§ 2–4. MLI is the unpadded byte length, encoded in 32 bits.
def paddedLength (length : Nat) : Nat := ((length + 7) / 8) * 8

def rfcLength (size mli : Nat) : Prop := size - 8 < mli ∧ mli ≤ size

theorem padded_length_admitted (length : Nat) (nonempty : 0 < length) :
    8 ≤ paddedLength length ∧ paddedLength length % 8 = 0 ∧
      rfcLength (paddedLength length) length := by
  unfold rfcLength paddedLength
  omega

theorem packet_length_bounds (length : Nat) :
    length + 8 ≤ paddedLength length + 8 ∧ paddedLength length + 8 ≤ length + 15 := by
  unfold paddedLength
  omega

theorem mli_word_exact (length : Nat) (fits : length < 2 ^ 32) :
    (BitVec.ofNat 32 length).toNat = length := by
  exact Nat.mod_eq_of_lt fits

-- A top bit extracted after unsigned 64-bit subtraction is the borrow bit
-- for nonnegative values narrower than 32 bits, including invalid MLIs.
def highBorrow (left right : Nat) : Nat :=
  (((BitVec.ofNat 64 left - BitVec.ofNat 64 right) >>> 63).toNat)

theorem high_borrow_exact (left right : Nat) (leftFits : left < 2 ^ 32) (rightFits : right < 2 ^ 32) :
    highBorrow left right = if left < right then 1 else 0 := by
  have leftWord : left < 2 ^ 64 := by omega
  have rightWord : right < 2 ^ 64 := by omega
  unfold highBorrow
  rw [BitVec.toNat_ushiftRight, BitVec.toNat_sub, BitVec.toNat_ofNat, BitVec.toNat_ofNat,
    Nat.mod_eq_of_lt leftWord, Nat.mod_eq_of_lt rightWord, Nat.shiftRight_eq_div_pow]
  by_cases underflow : left < right
  · have small : 2 ^ 64 - right + left < 2 ^ 64 := by omega
    rw [Nat.mod_eq_of_lt small, if_pos underflow]
    omega
  · have split : 2 ^ 64 - right + left = (left - right) + 2 ^ 64 := by omega
    have small : left - right < 2 ^ 64 := by omega
    rw [split, Nat.add_mod_right, Nat.mod_eq_of_lt small, if_neg underflow]
    omega

def lengthMask (size mli : Nat) : Nat :=
  (1 - highBorrow size mli) &&& highBorrow (size - 8) mli

theorem length_mask_exact (size mli : Nat) (sizeFits : size < 2 ^ 32) (mliFits : mli < 2 ^ 32) :
    lengthMask size mli = 1 ↔ rfcLength size mli := by
  have shorterFits : size - 8 < 2 ^ 32 := by omega
  rw [lengthMask, high_borrow_exact _ _ sizeFits mliFits, high_borrow_exact _ _ shorterFits mliFits]
  by_cases upper : mli ≤ size
  · have noBorrow : ¬ size < mli := by omega
    by_cases lower : size - 8 < mli <;> simp [noBorrow, lower, upper, rfcLength]
  · have borrow : size < mli := by omega
    by_cases lower : size - 8 < mli <;> simp [borrow, lower, upper, rfcLength]

def paddingMask (index mli : Nat) : Byte :=
  0 - BitVec.ofNat 8 (1 - highBorrow index mli)

theorem padding_mask_exact (index mli : Nat) (indexFits : index < 2 ^ 32) (mliFits : mli < 2 ^ 32) :
    paddingMask index mli = if mli ≤ index then 255 else 0 := by
  rw [paddingMask, high_borrow_exact _ _ indexFits mliFits]
  by_cases atPadding : mli ≤ index
  · have noBorrow : ¬ index < mli := by omega
    simp only [atPadding, noBorrow, if_false, if_true]
    decide
  · have borrow : index < mli := by omega
    simp only [atPadding, borrow, if_false, if_true]
    decide

-- The final seven publicly indexed bytes include every padding octet of an
-- admitted message. The mask selects only those at and above the decoded MLI.
theorem fixed_tail_equivalence (byteAt : Nat → Byte) (size mli : Nat)
    (sizeFits : size < 2 ^ 32) (admitted : rfcLength size mli) :
    (∀ index, size - 7 ≤ index → index < size → byteAt index &&& paddingMask index mli = 0) ↔
      (∀ index, mli ≤ index → index < size → byteAt index = 0) := by
  obtain ⟨minMli, maxMli⟩ := admitted
  have mliFits : mli < 2 ^ 32 := by omega
  have fullMask : (255 : Byte) = BitVec.allOnes 8 := by decide
  constructor
  · intro fixed index atPadding inBlock
    have inTail : size - 7 ≤ index := by omega
    have indexFits : index < 2 ^ 32 := by omega
    have masked := fixed index inTail inBlock
    rw [padding_mask_exact index mli indexFits mliFits, if_pos atPadding, fullMask,
      BitVec.and_allOnes] at masked
    exact masked
  · intro reference index _ inBlock
    have indexFits : index < 2 ^ 32 := by omega
    rw [padding_mask_exact index mli indexFits mliFits]
    by_cases atPadding : mli ≤ index
    · simp [atPadding, reference index atPadding inBlock]
    · simp [atPadding]

theorem fold_or_zero (octets : List Byte) (initial : Byte) :
    octets.foldl (· ||| ·) initial = 0 ↔ initial = 0 ∧ ∀ byte ∈ octets, byte = 0 := by
  induction octets generalizing initial with
  | nil => simp
  | cons byte tail ih =>
    have joined : initial ||| byte = (0 : Byte) ↔ initial = 0 ∧ byte = 0 :=
      BitVec.or_eq_zero_iff
    rw [List.foldl_cons, ih, joined]
    simp [and_assoc]

def paddingAccumulator (byteAt : Nat → Byte) (size mli : Nat) : Byte :=
  let start := size - 7
  ((List.range 7).map (fun offset => byteAt (start + offset) &&& paddingMask (start + offset) mli)).foldl
    (· ||| ·) 0

theorem padding_accumulator_exact (byteAt : Nat → Byte) (size mli : Nat)
    (sizeMin : 8 ≤ size) (sizeFits : size < 2 ^ 32) (admitted : rfcLength size mli) :
    paddingAccumulator byteAt size mli = 0 ↔
      (∀ index, mli ≤ index → index < size → byteAt index = 0) := by
  rw [← fixed_tail_equivalence byteAt size mli sizeFits admitted, paddingAccumulator, fold_or_zero]
  constructor
  · rintro ⟨_, checked⟩ index inTail inBlock
    let offset := index - (size - 7)
    have indexExact : size - 7 + offset = index := by dsimp [offset]; omega
    have inWindow : offset ∈ List.range 7 := List.mem_range.mpr (by dsimp [offset]; omega)
    have masked := checked _ (List.mem_map.mpr ⟨offset, inWindow, rfl⟩)
    simpa only [indexExact] using masked
  · intro checked
    refine ⟨rfl, ?_⟩
    intro value member
    obtain ⟨offset, inWindow, rfl⟩ := List.mem_map.mp member
    have upper : offset < 7 := List.mem_range.mp inWindow
    exact checked (size - 7 + offset) (by omega) (by omega)

#print axioms padded_length_admitted
#print axioms packet_length_bounds
#print axioms mli_word_exact
#print axioms high_borrow_exact
#print axioms length_mask_exact
#print axioms padding_mask_exact
#print axioms fixed_tail_equivalence
#print axioms fold_or_zero
#print axioms padding_accumulator_exact

end Abc.Spec.AesWrapPadding

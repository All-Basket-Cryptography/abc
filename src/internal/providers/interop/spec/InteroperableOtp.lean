import Init.Data.List.Lemmas
import Init.Omega

namespace Abc.Spec.Interop.Otp

abbrev Byte := Fin 256

-- RFC 4226 dynamically chooses an offset from the tag's final octet.
def dynamicOffset (last : Byte) : Nat := last.val % 16

theorem dynamic_offset_bound (last : Byte) : dynamicOffset last < 16 :=
  Nat.mod_lt _ (by decide)

theorem dynamic_truncation_in_bounds (tagWidth : Nat)
    (supported : tagWidth = 20 ∨ tagWidth = 32 ∨ tagWidth = 64)
    (last : Byte) (position : Nat) (withinWord : position < 4) :
    dynamicOffset last + position < tagWidth := by
  have offsetBound := dynamic_offset_bound last
  omega

def packWord (a b c d : Byte) : Nat :=
  16777216 * a.val + 65536 * b.val + 256 * c.val + d.val

def maskedWord (a b c d : Byte) : Nat := packWord a b c d % 2147483648

theorem packed_word_fits (a b c d : Byte) : packWord a b c d < 4294967296 := by
  rcases a with ⟨a, ha⟩
  rcases b with ⟨b, hb⟩
  rcases c with ⟨c, hc⟩
  rcases d with ⟨d, hd⟩
  simp only [packWord]
  omega

theorem masked_word_fits (a b c d : Byte) : maskedWord a b c d < 2^31 := by
  exact Nat.mod_lt _ (by decide)

theorem masked_word_clears_only_high_bit (a b c d : Byte) :
    maskedWord a b c d = 16777216 * (a.val % 128) + 65536 * b.val + 256 * c.val + d.val := by
  rcases a with ⟨a, ha⟩
  rcases b with ⟨b, hb⟩
  rcases c with ⟨c, hc⟩
  rcases d with ⟨d, hd⟩
  simp only [maskedWord, packWord]
  omega

-- Big-endian fixed-width digits. Recursion retains leading zero digits.
def digits (base : Nat) : Nat → Nat → List Nat
  | 0, _ => []
  | width + 1, value => digits base width (value / base) ++ [value % base]

def decode (base : Nat) (encoded : List Nat) : Nat :=
  encoded.foldl (fun value digit => value * base + digit) 0

theorem digits_length (base width value : Nat) :
    (digits base width value).length = width := by
  induction width generalizing value with
  | zero => rfl
  | succ width ih => simp [digits, ih]

theorem digits_bounded (base width value : Nat) (positive : 0 < base) :
    ∀ digit ∈ digits base width value, digit < base := by
  induction width generalizing value with
  | zero => simp [digits]
  | succ width ih =>
    intro digit membership
    simp only [digits, List.mem_append, List.mem_singleton] at membership
    rcases membership with prior | rfl
    · exact ih _ _ prior
    · exact Nat.mod_lt _ positive

theorem decode_digits (base width value : Nat) (positive : 0 < base)
    (fits : value < base^width) : decode base (digits base width value) = value := by
  induction width generalizing value with
  | zero =>
    have isZero : value = 0 := by
      simp only [Nat.pow_zero] at fits
      omega
    simp [digits, decode, isZero]
  | succ width ih =>
    have quotientBound : value / base < base^width := by
      exact (Nat.div_lt_iff_lt_mul positive).2 (by simpa [Nat.pow_succ] using fits)
    simp only [digits, decode, List.foldl_append, List.foldl_cons, List.foldl_nil]
    have prior := ih (value / base) quotientBound
    unfold decode at prior
    rw [prior, Nat.mul_comm (value / base) base]
    exact Nat.div_add_mod value base

def movingFactor (seconds : Nat) : Nat := seconds / 30

theorem unix_time_window (seconds : Nat) :
    30 * movingFactor seconds ≤ seconds ∧ seconds < 30 * movingFactor seconds + 30 := by
  unfold movingFactor
  omega

theorem unix_time_in_step (step offset : Nat) (withinStep : offset < 30) :
    movingFactor (30 * step + offset) = step := by
  unfold movingFactor
  omega

theorem unix_time_factor_may_be_encoded (seconds : Nat) (valid : seconds < 2^64) :
    movingFactor seconds < 2^64 :=
  Nat.lt_of_le_of_lt (Nat.div_le_self _ _) valid

def counterBytes (counter : Nat) : List Nat := digits 256 8 counter

theorem counter_wire_roundtrip (counter : Nat) (valid : counter < 2^64) :
    (counterBytes counter).length = 8 ∧ decode 256 (counterBytes counter) = counter := by
  exact ⟨digits_length _ _ _, decode_digits _ _ _ (by decide) valid⟩

def otpNumber (width : Nat) (a b c d : Byte) : Nat := maskedWord a b c d % 10^width

def asciiCode (width : Nat) (a b c d : Byte) : List Nat :=
  (digits 10 width (otpNumber width a b c d)).map (fun digit => 48 + digit)

theorem otp_number_fits (width : Nat) (a b c d : Byte) :
    otpNumber width a b c d < 10^width := by
  exact Nat.mod_lt _ (Nat.pow_pos (by decide))

theorem ascii_code_contract (width : Nat) (a b c d : Byte) :
    (asciiCode width a b c d).length = width ∧
    (∀ octet ∈ asciiCode width a b c d, 48 ≤ octet ∧ octet ≤ 57) ∧
    decode 10 ((asciiCode width a b c d).map (· - 48)) = otpNumber width a b c d := by
  refine ⟨?_, ?_, ?_⟩
  · simp [asciiCode, digits_length]
  · intro octet membership
    obtain ⟨digit, prior, equal⟩ := List.mem_map.mp membership
    have bounded := digits_bounded 10 width (otpNumber width a b c d) (by decide) digit prior
    omega
  · simpa [asciiCode, List.map_map, Function.comp_def] using
      decode_digits 10 width (otpNumber width a b c d) (by decide) (otp_number_fits width a b c d)

#print axioms dynamic_truncation_in_bounds
#print axioms packed_word_fits
#print axioms masked_word_fits
#print axioms masked_word_clears_only_high_bit
#print axioms digits_length
#print axioms digits_bounded
#print axioms decode_digits
#print axioms unix_time_window
#print axioms unix_time_in_step
#print axioms unix_time_factor_may_be_encoded
#print axioms counter_wire_roundtrip
#print axioms ascii_code_contract

end Abc.Spec.Interop.Otp

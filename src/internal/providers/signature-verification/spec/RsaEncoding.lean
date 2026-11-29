import Std

/-! Executable wire and verification model for RFC 8017 with byte-aligned moduli,
    e = 65537, SHA-2 DigestInfo and the profile's exact PSS salt length.
    The hash is a parameter, and the public RSA step uses natural numbers. -/

namespace SignatureVerification.RSA

def os2ip : List UInt8 → Nat
  | [] => 0
  | byte :: rest => byte.toNat * 256 ^ rest.length + os2ip rest

private def digits : Nat → Nat → List UInt8
  | 0, _ => []
  | width + 1, value =>
      UInt8.ofNat (value / (256 ^ width)) :: digits width (value % (256 ^ width))

def i2osp (width value : Nat) : Option (List UInt8) :=
  if value < 256 ^ width then some (digits width value) else none

@[simp] private theorem digits_length (width value : Nat) :
    (digits width value).length = width := by
  induction width generalizing value with
  | zero => rfl
  | succ width ih => simp [digits, ih]

theorem os2ip_bound (bytes : List UInt8) : os2ip bytes < 256 ^ bytes.length := by
  induction bytes with
  | nil => simp [os2ip]
  | cons byte rest ih =>
    have hbyte : byte.toNat < 256 := byte.toNat_lt
    have hmul := Nat.mul_le_mul_right (256 ^ rest.length) (show byte.toNat + 1 ≤ 256 by omega)
    simp only [os2ip, List.length_cons, Nat.pow_succ, Nat.add_mul, Nat.one_mul] at *
    have hcomm := Nat.mul_comm 256 (256 ^ rest.length)
    omega

private theorem os2ip_digits (width value : Nat) (bound : value < 256 ^ width) :
    os2ip (digits width value) = value := by
  induction width generalizing value with
  | zero => simpa [digits, os2ip] using (show 0 = value by simp at bound; omega)
  | succ width ih =>
    have hp : 0 < 256 ^ width := Nat.pow_pos (by decide)
    have hdiv : value / (256 ^ width) < 256 := by
      apply (Nat.div_lt_iff_lt_mul hp).2
      simpa [Nat.pow_succ, Nat.mul_comm] using bound
    have hm := Nat.mod_lt value hp
    simp [digits, os2ip, ih _ hm, Nat.mod_eq_of_lt hdiv,
      Nat.mul_comm (value / 256 ^ width), Nat.div_add_mod]

private theorem digits_os2ip (bytes : List UInt8) :
    digits bytes.length (os2ip bytes) = bytes := by
  induction bytes with
  | nil => rfl
  | cons byte rest ih =>
    let p := 256 ^ rest.length
    have hp : 0 < p := Nat.pow_pos (by decide)
    have hr : os2ip rest < p := os2ip_bound rest
    change UInt8.ofNat ((byte.toNat * p + os2ip rest) / p) ::
      digits rest.length ((byte.toNat * p + os2ip rest) % p) = byte :: rest
    have hd : (byte.toNat * p + os2ip rest) / p = byte.toNat := by
      rw [Nat.add_comm (byte.toNat * p), Nat.mul_comm byte.toNat p,
        Nat.add_mul_div_left _ _ hp, Nat.div_eq_of_lt hr]
      simp
    have hm : (byte.toNat * p + os2ip rest) % p = os2ip rest := by
      simp [Nat.add_mod, Nat.mod_eq_of_lt hr]
    rw [hd, hm, UInt8.ofNat_toNat, ih]

theorem os2ip_i2osp (width value : Nat) (bytes : List UInt8)
    (encoded : i2osp width value = some bytes) :
    bytes.length = width ∧ os2ip bytes = value := by
  unfold i2osp at encoded
  split at encoded
  · cases encoded
    exact ⟨digits_length _ _, os2ip_digits _ _ (by assumption)⟩
  · contradiction

theorem i2osp_os2ip (bytes : List UInt8) :
    i2osp bytes.length (os2ip bytes) = some bytes := by
  simp [i2osp, os2ip_bound, digits_os2ip]

theorem i2osp_rejects_overflow (width value : Nat) (bound : 256 ^ width ≤ value) :
    i2osp width value = none := by
  simp [i2osp, Nat.not_lt.mpr bound]

def modulusAccepted (width : Nat) (key : List UInt8) : Bool :=
  key.length == width &&
    (key.headD 0).toNat >= 128 && (key.getLastD 0).toNat % 2 == 1

theorem modulusAccepted_exact_length (width : Nat) (key : List UInt8)
    (accepted : modulusAccepted width key = true) :
    key.length = width ∧ (key.headD 0).toNat ≥ 128 ∧ (key.getLastD 0).toNat % 2 = 1 := by
  simpa [modulusAccepted, and_assoc] using accepted

theorem admitted_modulus_bit_bounds (width : Nat) (key : List UInt8)
    (accepted : modulusAccepted width key = true) :
    128 * 256 ^ (width - 1) ≤ os2ip key ∧ os2ip key < 256 ^ width := by
  obtain ⟨hwidth, htop, _⟩ := modulusAccepted_exact_length width key accepted
  cases key with
  | nil => simp at htop
  | cons byte rest =>
    simp only [List.length_cons, List.headD_cons] at hwidth htop
    subst width
    refine ⟨?_, os2ip_bound _⟩
    simp [os2ip]
    exact Nat.le_trans (Nat.mul_le_mul_right _ htop) (Nat.le_add_right _ _)

theorem os2ip_parity (bytes : List UInt8) :
    os2ip bytes % 2 = (bytes.getLastD 0).toNat % 2 := by
  induction bytes with
  | nil => decide
  | cons byte rest ih =>
    cases rest with
    | nil => simp [os2ip]
    | cons last tail =>
      change (byte.toNat * 256 ^ (last :: tail).length + os2ip (last :: tail)) % 2 =
        ((last :: tail).getLastD 0).toNat % 2
      have hEven : (256 ^ (last :: tail).length) % 2 = 0 := by
        rw [List.length_cons, Nat.pow_succ, Nat.mul_mod]
        simp
      rw [Nat.add_mod, Nat.mul_mod, hEven, Nat.mul_zero, Nat.zero_mod,
        Nat.zero_add, Nat.mod_mod]
      exact ih

theorem admitted_modulus_is_odd (width : Nat) (key : List UInt8)
    (accepted : modulusAccepted width key = true) : os2ip key % 2 = 1 := by
  rw [os2ip_parity]
  exact (modulusAccepted_exact_length _ _ accepted).2.2

private def squareRepeated (modulus base : Nat) : Nat → Nat
  | 0 => base % modulus
  | n + 1 => (squareRepeated modulus base n) ^ 2 % modulus

private theorem squareRepeated_correct (modulus base n : Nat) :
    squareRepeated modulus base n = base ^ (2 ^ n) % modulus := by
  induction n with
  | zero => simp [squareRepeated]
  | succ count ih =>
    rw [squareRepeated, ih, ← Nat.pow_mod, ← Nat.pow_mul, ← Nat.pow_succ]

def publicPower (modulus representative : Nat) : Nat :=
  (squareRepeated modulus representative 16 * (representative % modulus)) % modulus

set_option exponentiation.threshold 65537 in
theorem publicPower_correct (modulus representative : Nat) :
    publicPower modulus representative = representative ^ 65537 % modulus := by
  rw [publicPower, squareRepeated_correct, ← Nat.mul_mod, ← Nat.pow_succ]

def rsavp1 (modulus representative : Nat) : Option Nat :=
  if representative < modulus then some (publicPower modulus representative) else none

theorem rsavp1_rejects_out_of_range (modulus representative : Nat)
    (bound : modulus ≤ representative) : rsavp1 modulus representative = none := by
  simp [rsavp1, Nat.not_lt.mpr bound]

set_option exponentiation.threshold 65537 in
theorem rsavp1_result (modulus representative value : Nat)
    (verified : rsavp1 modulus representative = some value) :
    representative < modulus ∧ value = representative ^ 65537 % modulus ∧ value < modulus := by
  unfold rsavp1 at verified
  split at verified
  · rename_i h
    cases verified
    rw [publicPower_correct]
    exact ⟨h, rfl, Nat.mod_lt _ (Nat.zero_lt_of_lt h)⟩
  · contradiction

inductive Sha2 where
  | sha256 | sha384 | sha512
  deriving DecidableEq

def Sha2.width : Sha2 → Nat
  | .sha256 => 32
  | .sha384 => 48
  | .sha512 => 64

def Sha2.derPrefix : Sha2 → List UInt8
  | .sha256 => [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
      0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20]
  | .sha384 => [0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
      0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30]
  | .sha512 => [0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
      0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40]

@[simp] theorem Sha2.derPrefix_length (hash : Sha2) : hash.derPrefix.length = 19 := by
  cases hash <;> rfl

def pkcs1Bytes (hash : Sha2) (width : Nat) (digest : List UInt8) : List UInt8 :=
  [0, 1] ++ List.replicate (width - (3 + 19 + hash.width)) 0xff ++
    [0] ++ hash.derPrefix ++ digest

def pkcs1Verify (hash : Sha2) (width : Nat) (digest encoded : List UInt8) : Bool :=
  digest.length == hash.width && 11 + 19 + hash.width ≤ width &&
    encoded == pkcs1Bytes hash width digest

theorem pkcs1_exact_encoding (hash : Sha2) (width : Nat) (digest encoded : List UInt8) :
    pkcs1Verify hash width digest encoded = true ↔
      digest.length = hash.width ∧ 8 ≤ width - (3 + 19 + hash.width) ∧
      encoded = pkcs1Bytes hash width digest := by
  simp only [pkcs1Verify, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, and_assoc]
  constructor
  · rintro ⟨hd, hp, he⟩
    exact ⟨hd, by omega, he⟩
  · rintro ⟨hd, hp, he⟩
    exact ⟨hd, by omega, he⟩

theorem pkcs1_encoded_width (hash : Sha2) (width : Nat) (digest encoded : List UInt8)
    (accepted : pkcs1Verify hash width digest encoded = true) : encoded.length = width := by
  obtain ⟨hd, hp, he⟩ := (pkcs1_exact_encoding _ _ _ _).mp accepted
  rw [he]
  simp [pkcs1Bytes, hd]
  omega

theorem pkcs1_rejects_changed_encoding (hash : Sha2) (width : Nat) (digest encoded : List UInt8)
    (changed : encoded ≠ pkcs1Bytes hash width digest) :
    pkcs1Verify hash width digest encoded = false := by
  cases h : pkcs1Verify hash width digest encoded
  · rfl
  · exact (changed ((pkcs1_exact_encoding _ _ _ _).mp h).2.2).elim

def clearTop : List UInt8 → List UInt8
  | [] => []
  | first :: rest => UInt8.ofNat (first.toNat % 128) :: rest

@[simp] theorem clearTop_length (bytes : List UInt8) :
    (clearTop bytes).length = bytes.length := by
  cases bytes <;> rfl

theorem clearTop_high_bit (bytes : List UInt8) :
    ((clearTop bytes).headD 0).toNat < 128 := by
  cases bytes with
  | nil => decide
  | cons byte rest =>
    have h : byte.toNat % 128 < 128 := Nat.mod_lt _ (by decide)
    simpa [clearTop, UInt8.toNat_ofNat, Nat.mod_eq_of_lt (show byte.toNat % 128 < 256 by omega)]
      using h

def mgf1 (digest : List UInt8 → List UInt8) (hLen width : Nat) (seed : List UInt8) :
    List UInt8 :=
  let blocks := (width + hLen - 1) / hLen
  ((List.range blocks).flatMap fun n => digest (seed ++ digits 4 n)).take width

theorem mgf1_counter_encoding (n : Nat) (h : n < 2 ^ 32) :
    (digits 4 n).length = 4 ∧ os2ip (digits 4 n) = n := by
  exact ⟨digits_length _ _, os2ip_digits _ _ (by simpa using h)⟩

private theorem length_flatMap_fixed {α β : Type} (f : α → List β) (width : Nat)
    (fixed : ∀ x, (f x).length = width) (items : List α) :
    (items.flatMap f).length = items.length * width := by
  induction items with
  | nil => simp
  | cons item rest ih => simp [List.flatMap_cons, fixed, ih, Nat.succ_mul, Nat.add_comm]

theorem mgf1_length (digest : List UInt8 → List UInt8) (hLen width : Nat) (seed : List UInt8)
    (fixed : ∀ msg, (digest msg).length = hLen) (hpositive : hLen > 0) :
    (mgf1 digest hLen width seed).length = width := by
  have hb := length_flatMap_fixed (fun n => digest (seed ++ digits 4 n)) hLen
    (fun n => fixed _) (List.range ((width + hLen - 1) / hLen))
  have hceil : width ≤ (width + hLen - 1) / hLen * hLen := by
    have hmod := Nat.mod_lt (width + hLen - 1) hpositive
    have heq := Nat.div_add_mod (width + hLen - 1) hLen
    rw [Nat.mul_comm ((width + hLen - 1) / hLen)]
    omega
  simp [mgf1, List.length_take, hb, Nat.min_eq_left hceil]

def pssDB (dbWidth hLen : Nat) (salt : List UInt8) : List UInt8 :=
  List.replicate (dbWidth - hLen - 1) 0 ++ [1] ++ salt

def pssDecode (digest : List UInt8 → List UInt8) (hash : Sha2) (width : Nat)
    (encoded : List UInt8) : Option (List UInt8 × List UInt8) :=
  let hLen := hash.width
  let dbWidth := width - hLen - 1
  if encoded.length = width ∧ 2 * hLen + 2 ≤ width ∧
      encoded.getLastD 0 = 0xbc ∧ (encoded.headD 0).toNat < 128 then
    let h := (encoded.drop dbWidth).take hLen
    let masked := encoded.take dbWidth
    let db := clearTop (List.zipWith (· ^^^ ·) masked (mgf1 digest hLen dbWidth h))
    let salt := db.drop (dbWidth - hLen)
    if salt.length = hLen ∧ db = pssDB dbWidth hLen salt then some (h, salt) else none
  else none

def pssVerify (digest : List UInt8 → List UInt8) (hash : Sha2) (width : Nat)
    (message encoded : List UInt8) : Bool :=
  match pssDecode digest hash width encoded with
  | none => false
  | some (h, salt) => h == digest (List.replicate 8 0 ++ digest message ++ salt)

theorem pss_byte_aligned_emlen (width : Nat) (positive : 0 < width) :
    (8 * width - 1 + 7) / 8 = width := by omega

theorem pss_decode_shape (digest : List UInt8 → List UInt8) (hash : Sha2) (width : Nat)
    (encoded h salt : List UInt8) (decoded : pssDecode digest hash width encoded = some (h, salt)) :
    encoded.length = width ∧ 2 * hash.width + 2 ≤ width ∧
      encoded.getLastD 0 = 0xbc ∧ (encoded.headD 0).toNat < 128 ∧
      h.length = hash.width ∧ salt.length = hash.width := by
  unfold pssDecode at decoded
  dsimp only at decoded
  split at decoded
  · rename_i guard
    split at decoded
    · rename_i dbGuard
      cases decoded
      refine ⟨guard.1, guard.2.1, guard.2.2.1, guard.2.2.2, ?_, dbGuard.1⟩
      simp only [List.length_take, List.length_drop, guard.1]
      rw [Nat.min_eq_left]
      omega
    · contradiction
  · contradiction

theorem pss_decode_data_block (digest : List UInt8 → List UInt8) (hash : Sha2) (width : Nat)
    (encoded h salt : List UInt8) (decoded : pssDecode digest hash width encoded = some (h, salt)) :
    let dbWidth := width - hash.width - 1
    clearTop (List.zipWith (· ^^^ ·) (encoded.take dbWidth) (mgf1 digest hash.width dbWidth h)) =
      List.replicate (dbWidth - hash.width - 1) 0 ++ [1] ++ salt := by
  unfold pssDecode at decoded
  dsimp only at decoded ⊢
  split at decoded
  · split at decoded
    · rename_i guard
      cases decoded
      exact guard.2
    · contradiction
  · contradiction

theorem pss_verify_requires_exact_salt (digest : List UInt8 → List UInt8) (hash : Sha2)
    (width : Nat) (message encoded : List UInt8)
    (accepted : pssVerify digest hash width message encoded = true) :
    ∃ h salt, pssDecode digest hash width encoded = some (h, salt) ∧
      salt.length = hash.width ∧ h = digest (List.replicate 8 0 ++ digest message ++ salt) := by
  unfold pssVerify at accepted
  cases hDecode : pssDecode digest hash width encoded with
  | none => simp [hDecode] at accepted
  | some pair =>
    obtain ⟨h, salt⟩ := pair
    refine ⟨h, salt, rfl, (pss_decode_shape _ _ _ _ _ _ hDecode).2.2.2.2.2, ?_⟩
    simpa [hDecode] using accepted

theorem profiles_rsa_parameters_fit : ∀ width ∈ [256, 384, 512], ∀ hash : Sha2,
    11 + 19 + hash.width ≤ width ∧ 2 * hash.width + 2 ≤ width ∧ width ≤ 2 ^ 32 := by
  intro width hw hash
  simp only [List.mem_cons, List.mem_nil_iff, or_false] at hw
  rcases hw with h | h | h <;> subst width <;> cases hash <;> decide

def verify (digest : List UInt8 → List UInt8) (hash : Sha2) (usePss : Bool) (width : Nat)
    (key message signature : List UInt8) : Bool :=
  if modulusAccepted width key && signature.length == width then
    match rsavp1 (os2ip key) (os2ip signature) >>= i2osp width with
    | none => false
    | some encoded =>
        if usePss then pssVerify digest hash width message encoded
        else pkcs1Verify hash width (digest message) encoded
  else false

theorem verify_rejects_representative (digest : List UInt8 → List UInt8) (hash : Sha2)
    (usePss : Bool) (width : Nat) (key message signature : List UInt8)
    (bound : os2ip key ≤ os2ip signature) :
    verify digest hash usePss width key message signature = false := by
  simp [verify, rsavp1_rejects_out_of_range _ _ bound]

#print axioms os2ip_bound
#print axioms os2ip_i2osp
#print axioms i2osp_os2ip
#print axioms i2osp_rejects_overflow
#print axioms modulusAccepted_exact_length
#print axioms admitted_modulus_bit_bounds
#print axioms admitted_modulus_is_odd
#print axioms publicPower_correct
#print axioms rsavp1_rejects_out_of_range
#print axioms rsavp1_result
#print axioms pkcs1_exact_encoding
#print axioms pkcs1_encoded_width
#print axioms pkcs1_rejects_changed_encoding
#print axioms clearTop_high_bit
#print axioms mgf1_counter_encoding
#print axioms mgf1_length
#print axioms pss_byte_aligned_emlen
#print axioms pss_decode_shape
#print axioms pss_decode_data_block
#print axioms pss_verify_requires_exact_salt
#print axioms profiles_rsa_parameters_fit
#print axioms verify_rejects_representative

end SignatureVerification.RSA

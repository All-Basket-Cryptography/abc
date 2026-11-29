import Std

/-!
Byte-oriented profile contracts for the twenty extended profiles. The
compression, permutation, AES, and keyed providers are delegated or abstract.
-/

namespace Abc.Spec.Extended

abbrev Byte := BitVec 8
abbrev Bytes := List Byte
abbrev Mac := Bytes → Bytes → Bytes

inductive Sha2 where
  | sha224 | sha384 | sha512_224 | sha512_256

def Sha2.blockBytes : Sha2 → Nat
  | .sha224 => 64
  | _ => 128

def Sha2.lengthBytes : Sha2 → Nat
  | .sha224 => 8
  | _ => 16

def Sha2.outputBytes : Sha2 → Nat
  | .sha224 | .sha512_224 => 28
  | .sha384 => 48
  | .sha512_256 => 32

/-- The byte encoding of the one bit and the fixed-width suffix follows the zeros. -/
def Sha2.zeroPadBytes (profile : Sha2) (length : Nat) : Nat :=
  profile.blockBytes - 1 - (length + profile.lengthBytes) % profile.blockBytes

theorem sha2_padding_layout (profile : Sha2) (length : Nat) :
    profile.zeroPadBytes length < profile.blockBytes ∧
    (length + 1 + profile.zeroPadBytes length + profile.lengthBytes) % profile.blockBytes = 0 := by
  cases profile <;> simp only [Sha2.blockBytes, Sha2.lengthBytes, Sha2.zeroPadBytes] <;> omega

theorem sha2_digest_width (profile : Sha2) :
    0 < profile.outputBytes ∧ profile.outputBytes ≤ profile.blockBytes := by
  cases profile <;> decide

inductive Sponge where
  | sha3_224 | sha3_384 | sha3_512 | shake128

def Sponge.rateBytes : Sponge → Nat
  | .sha3_224 => 144
  | .sha3_384 => 104
  | .sha3_512 => 72
  | .shake128 => 168

def Sponge.capacityBits : Sponge → Nat
  | .sha3_224 => 448
  | .sha3_384 => 768
  | .sha3_512 => 1024
  | .shake128 => 256

def Sponge.suffix : Sponge → Byte
  | .shake128 => 0x1f
  | _ => 0x06

/-- Final block encodes domain separation and the final pad bit, even at the same byte. -/
def Sponge.finalBlock (profile : Sponge) (tail : Bytes) : Bytes :=
  if tail.length + 1 = profile.rateBytes then
    tail ++ [profile.suffix ||| 0x80]
  else
    tail ++ [profile.suffix] ++ List.replicate (profile.rateBytes - tail.length - 2) 0 ++ [0x80]

theorem fips202_state_width (profile : Sponge) :
    8 * profile.rateBytes + profile.capacityBits = 1600 := by
  cases profile <;> decide

theorem fips202_final_block_width (profile : Sponge) (tail : Bytes)
    (fits : tail.length < profile.rateBytes) :
    (profile.finalBlock tail).length = profile.rateBytes := by
  unfold Sponge.finalBlock
  split <;> simp only [List.length_append, List.length_cons, List.length_nil,
    List.length_replicate] <;> omega

theorem fips202_domain_distinct (profile : Sponge) (isSHA3 : profile ≠ .shake128) :
    profile.suffix ≠ Sponge.shake128.suffix ∧
    profile.suffix ||| 0x80 ≠ Sponge.shake128.suffix ||| 0x80 := by
  cases profile <;> first | exact False.elim (isSHA3 rfl) | decide

/-- Preserve a full final 64-byte BLAKE2s block for the final-flagged compression. -/
def blake2sPending (length : Nat) : Nat := length - 64 * ((length - 1) / 64)

theorem blake2s_final_block (length : Nat) (nonempty : 0 < length) :
    0 < blake2sPending length ∧ blake2sPending length ≤ 64 ∧
    (64 ∣ length → blake2sPending length = 64) := by
  constructor
  · unfold blake2sPending
    omega
  constructor
  · unfold blake2sPending
    omega
  · rintro ⟨blocks, rfl⟩
    unfold blake2sPending
    omega

inductive Hmac where
  | sha384 | sha512 | sha3_256 | sha3_512

def Hmac.blockBytes : Hmac → Nat
  | .sha384 | .sha512 => 128
  | .sha3_256 => 136
  | .sha3_512 => 72

def Hmac.outputBytes : Hmac → Nat
  | .sha384 => 48
  | .sha512 | .sha3_512 => 64
  | .sha3_256 => 32

def Hmac.normalizedKey (profile : Hmac) (hash : Bytes → Bytes) (key : Bytes) : Bytes :=
  let shortKey := if key.length ≤ profile.blockBytes then key else hash key
  shortKey ++ List.replicate (profile.blockBytes - shortKey.length) 0

def Hmac.tag (profile : Hmac) (hash : Bytes → Bytes) (key input : Bytes) : Bytes :=
  let normalized := profile.normalizedKey hash key
  let inner := hash (normalized.map (· ^^^ 0x36) ++ input)
  hash (normalized.map (· ^^^ 0x5c) ++ inner)

theorem hmac_normalized_key_width (profile : Hmac) (hash : Bytes → Bytes)
    (width : ∀ data, (hash data).length = profile.outputBytes) (key : Bytes) :
    (profile.normalizedKey hash key).length = profile.blockBytes := by
  have fits : profile.outputBytes ≤ profile.blockBytes := by cases profile <;> decide
  unfold Hmac.normalizedKey
  split <;> simp only [List.length_append, List.length_replicate, width] <;> omega

theorem hmac_full_tag_width (profile : Hmac) (hash : Bytes → Bytes)
    (width : ∀ data, (hash data).length = profile.outputBytes) (key input : Bytes) :
    (profile.tag hash key input).length = profile.outputBytes :=
  width _

inductive KdfPrf where
  | sha384 | sha512

def KdfPrf.outputBytes : KdfPrf → Nat
  | .sha384 => 48
  | .sha512 => 64

def KdfPrf.blocks (profile : KdfPrf) (length : Nat) : Nat :=
  (length + profile.outputBytes - 1) / profile.outputBytes

theorem kdf_block_count_covers (profile : KdfPrf) (length : Nat) :
    length ≤ profile.blocks length * profile.outputBytes := by
  cases profile <;> simp only [KdfPrf.blocks, KdfPrf.outputBytes] <;> omega

def hkdfCounter (index : Nat) : Byte := BitVec.ofNat 8 index

/-- RFC 5869 sections 2.2 and 2.3. T(0) is empty. -/
def hkdfBlock (mac : Mac) (prk info : Bytes) : Nat → Bytes
  | 0 => []
  | i + 1 => mac prk (hkdfBlock mac prk info i ++ info ++ [hkdfCounter (i + 1)])

def hkdfMaterial (mac : Mac) (prk info : Bytes) : Nat → Bytes
  | 0 => []
  | i + 1 => hkdfMaterial mac prk info i ++ hkdfBlock mac prk info (i + 1)

def hkdf (profile : KdfPrf) (mac : Mac) (salt input info : Bytes) (length : Nat) : Option Bytes :=
  if length ≤ 255 * profile.outputBytes then
    let prk := mac (if salt.isEmpty then List.replicate profile.outputBytes 0 else salt) input
    some ((hkdfMaterial mac prk info (profile.blocks length)).take length)
  else none

theorem hkdf_nonzero_counter (profile : KdfPrf) (length index : Nat)
    (accepted : length ≤ 255 * profile.outputBytes) (used : index < profile.blocks length) :
    (hkdfCounter (index + 1)).toNat = index + 1 := by
  rw [hkdfCounter, BitVec.toNat_ofNat, Nat.mod_eq_of_lt]
  cases profile <;> simp only [KdfPrf.blocks, KdfPrf.outputBytes] at * <;> omega

theorem hkdf_material_length (profile : KdfPrf) (mac : Mac)
    (width : ∀ k m, (mac k m).length = profile.outputBytes) (prk info : Bytes) (blocks : Nat) :
    (hkdfMaterial mac prk info blocks).length = blocks * profile.outputBytes := by
  induction blocks with
  | zero => simp [hkdfMaterial]
  | succ i ih => simp [hkdfMaterial, hkdfBlock, width, ih, Nat.succ_mul]

theorem hkdf_outputs_exact_length (profile : KdfPrf) (mac : Mac)
    (width : ∀ k m, (mac k m).length = profile.outputBytes) (salt input info : Bytes)
    (length : Nat) (accepted : length ≤ 255 * profile.outputBytes) :
    (hkdf profile mac salt input info length).map List.length = some length := by
  simp only [hkdf, if_pos accepted, Option.map_some, List.length_take]
  rw [hkdf_material_length profile mac width, Nat.min_eq_left (kdf_block_count_covers profile length)]

theorem hkdf_rejects_excess_length (profile : KdfPrf) (mac : Mac)
    (salt input info : Bytes) (length : Nat) (excess : 255 * profile.outputBytes < length) :
    hkdf profile mac salt input info length = none := by
  simp [hkdf, Nat.not_le_of_gt excess]

def pbkdf2MaxIterations : Nat := 2147483647
def pbkdf2MaxLength : Nat := pbkdf2MaxIterations / 8

def blockIndexBytes (index : Nat) : Bytes :=
  [BitVec.ofNat 8 (index / 16777216), BitVec.ofNat 8 (index / 65536),
   BitVec.ofNat 8 (index / 256), BitVec.ofNat 8 index]

def decodeIndex (index : Nat) : Nat :=
  ((blockIndexBytes index)[0]!).toNat * 16777216 +
  ((blockIndexBytes index)[1]!).toNat * 65536 +
  ((blockIndexBytes index)[2]!).toNat * 256 +
  ((blockIndexBytes index)[3]!).toNat

theorem pbkdf2_index_is_one_based_and_exact (profile : KdfPrf) (length index : Nat)
    (accepted : length ≤ pbkdf2MaxLength) (used : index < profile.blocks length) :
    0 < index + 1 ∧ decodeIndex (index + 1) = index + 1 := by
  have encodable : index + 1 < 2^32 := by
    cases profile <;> simp only [KdfPrf.blocks, KdfPrf.outputBytes,
      pbkdf2MaxLength, pbkdf2MaxIterations] at * <;> omega
  simp only [decodeIndex, blockIndexBytes, List.getElem!_cons_zero,
    List.getElem!_cons_succ, BitVec.toNat_ofNat]
  omega

/-- RFC 8018 section 5.2. Track both the previous Uj and the running XOR. -/
def pbkdf2Step (mac : Mac) (password : Bytes) (state : Bytes × Bytes) : Bytes × Bytes :=
  let next := mac password state.1
  (next, List.zipWith (· ^^^ ·) state.2 next)

def pbkdf2Rounds (mac : Mac) (password : Bytes) : Nat → Bytes × Bytes → Bytes × Bytes
  | 0, state => state
  | rounds + 1, state => pbkdf2Rounds mac password rounds (pbkdf2Step mac password state)

def pbkdf2Block (mac : Mac) (password salt : Bytes) (rounds index : Nat) : Bytes :=
  let first := mac password (salt ++ blockIndexBytes index)
  (pbkdf2Rounds mac password (rounds - 1) (first, first)).2

def pbkdf2Material (mac : Mac) (password salt : Bytes) (rounds : Nat) : Nat → Bytes
  | 0 => []
  | i + 1 => pbkdf2Material mac password salt rounds i ++ pbkdf2Block mac password salt rounds (i + 1)

def pbkdf2 (profile : KdfPrf) (mac : Mac) (password salt : Bytes) (rounds length : Nat) : Option Bytes :=
  if 0 < rounds ∧ rounds ≤ pbkdf2MaxIterations ∧ 0 < length ∧ length ≤ pbkdf2MaxLength then
    some ((pbkdf2Material mac password salt rounds (profile.blocks length)).take length)
  else none

theorem pbkdf2_rounds_preserve_width (profile : KdfPrf) (mac : Mac)
    (width : ∀ k m, (mac k m).length = profile.outputBytes) (password : Bytes)
    (rounds : Nat) (state : Bytes × Bytes) (accWidth : state.2.length = profile.outputBytes) :
    (pbkdf2Rounds mac password rounds state).2.length = profile.outputBytes := by
  induction rounds generalizing state with
  | zero => exact accWidth
  | succ rounds ih =>
    unfold pbkdf2Rounds
    apply ih
    simp [pbkdf2Step, List.length_zipWith, width, accWidth]

theorem pbkdf2_material_length (profile : KdfPrf) (mac : Mac)
    (width : ∀ k m, (mac k m).length = profile.outputBytes) (password salt : Bytes)
    (rounds blocks : Nat) :
    (pbkdf2Material mac password salt rounds blocks).length = blocks * profile.outputBytes := by
  induction blocks with
  | zero => simp [pbkdf2Material]
  | succ i ih =>
    simp [pbkdf2Material, pbkdf2Block, ih, Nat.succ_mul,
      pbkdf2_rounds_preserve_width profile mac width, width]

theorem pbkdf2_outputs_exact_length (profile : KdfPrf) (mac : Mac)
    (width : ∀ k m, (mac k m).length = profile.outputBytes) (password salt : Bytes)
    (rounds length : Nat) (accepted : 0 < rounds ∧ rounds ≤ pbkdf2MaxIterations ∧
      0 < length ∧ length ≤ pbkdf2MaxLength) :
    (pbkdf2 profile mac password salt rounds length).map List.length = some length := by
  simp only [pbkdf2, if_pos accepted, Option.map_some, List.length_take]
  rw [pbkdf2_material_length profile mac width, Nat.min_eq_left (kdf_block_count_covers profile length)]

theorem pbkdf2_rejects_invalid_bounds (profile : KdfPrf) (mac : Mac)
    (password salt : Bytes) (rounds length : Nat)
    (invalid : rounds = 0 ∨ pbkdf2MaxIterations < rounds ∨
      length = 0 ∨ pbkdf2MaxLength < length) :
    pbkdf2 profile mac password salt rounds length = none := by
  unfold pbkdf2
  split <;> rename_i accepted
  · omega
  · rfl

inductive Aes where
  | aes128 | aes192

def Aes.keyWords : Aes → Nat
  | .aes128 => 4
  | .aes192 => 6

def Aes.rounds : Aes → Nat
  | .aes128 => 10
  | .aes192 => 12

def Aes.expandedWords (profile : Aes) : Nat := 4 * (profile.rounds + 1)

theorem aes_round_key_in_bounds (profile : Aes) (round lane : Nat)
    (validRound : round ≤ profile.rounds) (validLane : lane < 4) :
    4 * round + lane < profile.expandedWords := by
  unfold Aes.expandedWords
  omega

theorem aes_schedule_predecessors (profile : Aes) (word : Nat)
    (generated : profile.keyWords ≤ word) (within : word < profile.expandedWords) :
    word - 1 < word ∧ word - profile.keyWords < word ∧
    word - 1 < profile.expandedWords ∧ word - profile.keyWords < profile.expandedWords := by
  cases profile <;> simp only [Aes.keyWords, Aes.rounds, Aes.expandedWords] at * <;> omega

def gcmMaxMessage : Nat := (2^32 - 2) * 16
def gcmMaxAad : Nat := (2^64 - 1) / 8

theorem gcm_96bit_counter_domain (length index : Nat)
    (payloadLimit : length ≤ gcmMaxMessage) (used : index < (length + 15) / 16) :
    1 < index + 2 ∧ (BitVec.ofNat 32 (index + 2)).toNat = index + 2 := by
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt] <;> simp only [gcmMaxMessage] at payloadLimit <;> omega

theorem gcm_aad_bit_length_exact (length : Nat) (accepted : length ≤ gcmMaxAad) :
    (BitVec.ofNat 64 (8 * length)).toNat = 8 * length := by
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt]
  simp only [gcmMaxAad] at accepted
  omega

#print axioms sha2_padding_layout
#print axioms sha2_digest_width
#print axioms fips202_state_width
#print axioms fips202_final_block_width
#print axioms fips202_domain_distinct
#print axioms blake2s_final_block
#print axioms hmac_normalized_key_width
#print axioms hmac_full_tag_width
#print axioms kdf_block_count_covers
#print axioms hkdf_nonzero_counter
#print axioms hkdf_outputs_exact_length
#print axioms hkdf_rejects_excess_length
#print axioms pbkdf2_index_is_one_based_and_exact
#print axioms pbkdf2_rounds_preserve_width
#print axioms pbkdf2_outputs_exact_length
#print axioms pbkdf2_rejects_invalid_bounds
#print axioms aes_round_key_in_bounds
#print axioms aes_schedule_predecessors
#print axioms gcm_96bit_counter_domain
#print axioms gcm_aad_bit_length_exact

end Abc.Spec.Extended

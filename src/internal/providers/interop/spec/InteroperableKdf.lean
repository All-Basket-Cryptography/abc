import Init.Data.List.Lemmas
import Init.Data.List.Nat.TakeDrop
import Init.Data.UInt.Lemmas
import Init.Omega

namespace Abc.Spec.Interop.Kdf

abbrev Bytes := List UInt8

inductive Hash
  | sha1 | sm3 | ripemd160 | sha224 | sha256 | sha512224 | sha512256
  | sha512 | sha3224 | sha3256 | sha3384 | sha3512

def Hash.blockBytes : Hash → Nat
  | .sha512224 | .sha512256 | .sha512 => 128
  | .sha3224 => 144
  | .sha3256 => 136
  | .sha3384 => 104
  | .sha3512 => 72
  | _ => 64

def Hash.outputBytes : Hash → Nat
  | .sha1 | .ripemd160 => 20
  | .sha224 | .sha512224 | .sha3224 => 28
  | .sm3 | .sha256 | .sha512256 | .sha3256 => 32
  | .sha3384 => 48
  | .sha512 | .sha3512 => 64

theorem hash_widths (hash : Hash) :
    0 < hash.outputBytes ∧ hash.outputBytes ≤ hash.blockBytes := by
  cases hash <;> decide

def padTo (width : Nat) (bytes : Bytes) : Bytes :=
  bytes ++ List.replicate (width - bytes.length) 0

def normalizedKey (width : Nat) (digest : Bytes → Bytes) (key : Bytes) : Bytes :=
  padTo width (if width < key.length then digest key else key)

theorem normalized_key_width (hash : Hash) (digest : Bytes → Bytes)
    (digestWidth : ∀ key, (digest key).length = hash.outputBytes) (key : Bytes) :
    (normalizedKey hash.blockBytes digest key).length = hash.blockBytes := by
  have sized : (if hash.blockBytes < key.length then digest key else key).length ≤ hash.blockBytes := by
    split
    · rw [digestWidth]
      exact (hash_widths hash).2
    · omega
  simp only [normalizedKey, padTo, List.length_append, List.length_replicate]
  omega

theorem normalize_long_key (hash : Hash) (digest : Bytes → Bytes)
    (digestWidth : ∀ key, (digest key).length = hash.outputBytes)
    (key : Bytes) (long : hash.blockBytes < key.length) :
    normalizedKey hash.blockBytes digest key = normalizedKey hash.blockBytes digest (digest key) := by
  have hashed : ¬ hash.blockBytes < (digest key).length := by
    rw [digestWidth]
    exact Nat.not_lt.mpr (hash_widths hash).2
  simp [normalizedKey, long, hashed]

theorem normalize_short_prefix (width : Nat) (digest : Bytes → Bytes)
    (key : Bytes) (short : key.length ≤ width) :
    (normalizedKey width digest key).take key.length = key := by
  simp [normalizedKey, padTo, Nat.not_lt.mpr short]

-- RFC 5869's absent salt is HashLen zero bytes. For HMAC, either writing
-- that salt or passing an empty key yields the same zero-normalized block.
theorem empty_salt_equivalence (hash : Hash) (digest : Bytes → Bytes) :
    normalizedKey hash.blockBytes digest [] =
      normalizedKey hash.blockBytes digest (List.replicate hash.outputBytes 0) := by
  have size := (hash_widths hash).2
  simp only [normalizedKey, padTo, List.length_nil, Nat.not_lt_zero, if_false,
    Nat.sub_zero, List.nil_append, List.length_replicate, Nat.not_lt.mpr size]
  rw [List.replicate_append_replicate]
  congr 1
  omega

def blocksNeeded (width length : Nat) : Nat :=
  if length = 0 then 0 else (length - 1) / width + 1

theorem blocks_cover (width length : Nat) (positive : 0 < width) :
    length ≤ blocksNeeded width length * width := by
  by_cases empty : length = 0
  · simp [empty]
  · have exactDivision := Nat.mod_add_div' (length - 1) width
    have remainder := Nat.mod_lt (length - 1) positive
    simp only [blocksNeeded, if_neg empty, Nat.add_mul, Nat.one_mul]
    omega

theorem blocks_bound (width length limit : Nat) (positive : 0 < width)
    (admitted : length ≤ limit * width) : blocksNeeded width length ≤ limit := by
  by_cases empty : length = 0
  · simp [blocksNeeded, empty]
  · have quotient : (length - 1) / width < limit :=
      (Nat.div_lt_iff_lt_mul positive).mpr (by omega)
    simp only [blocksNeeded, if_neg empty]
    omega

def expandBlocks (prf : Bytes → Bytes) (info : Bytes) : Nat → Nat → Bytes → Bytes
  | 0, _, _ => []
  | blocks + 1, index, previous =>
    let current := prf (previous ++ info ++ [UInt8.ofNat index])
    current ++ expandBlocks prf info blocks (index + 1) current

theorem expand_blocks_width (prf : Bytes → Bytes) (info : Bytes) (width : Nat)
    (uniform : ∀ input, (prf input).length = width) (blocks index : Nat) (previous : Bytes) :
    (expandBlocks prf info blocks index previous).length = blocks * width := by
  induction blocks generalizing index previous with
  | zero => simp [expandBlocks]
  | succ blocks ih => simp [expandBlocks, ih, uniform, Nat.succ_mul, Nat.add_comm]

theorem expand_blocks_prefix (prf : Bytes → Bytes) (info : Bytes)
    {small big : Nat} (within : small ≤ big) (index : Nat) (previous : Bytes) :
    ∃ tail, expandBlocks prf info big index previous =
      expandBlocks prf info small index previous ++ tail := by
  induction small generalizing big index previous with
  | zero => exact ⟨expandBlocks prf info big index previous, rfl⟩
  | succ small ih =>
    cases big with
    | zero => omega
    | succ big =>
      obtain ⟨tail, exactTail⟩ :=
        ih (big := big) (by omega) (index + 1) (prf (previous ++ info ++ [UInt8.ofNat index]))
      refine ⟨tail, ?_⟩
      simp only [expandBlocks]
      rw [exactTail, ← List.append_assoc]

def hkdfExpand (prf : Bytes → Bytes) (info : Bytes) (width length : Nat) : Bytes :=
  (expandBlocks prf info (blocksNeeded width length) 1 []).take length

theorem hkdf_output_width (prf : Bytes → Bytes) (info : Bytes) (width length : Nat)
    (positive : 0 < width) (uniform : ∀ input, (prf input).length = width) :
    (hkdfExpand prf info width length).length = length := by
  simp [hkdfExpand, expand_blocks_width prf info width uniform,
    Nat.min_eq_left (blocks_cover width length positive)]

theorem hkdf_counters_exact (width length index : Nat) (positive : 0 < width)
    (admitted : length ≤ 255 * width) (used : index < blocksNeeded width length) :
    (UInt8.ofNat (index + 1)).toNat = index + 1 := by
  have count := blocks_bound width length 255 positive admitted
  exact UInt8.toNat_ofNat_of_lt' (by change index + 1 < 256; omega)

theorem hkdf_counters_injective (width length i j : Nat) (positive : 0 < width)
    (admitted : length ≤ 255 * width) (useI : i < blocksNeeded width length)
    (useJ : j < blocksNeeded width length)
    (same : UInt8.ofNat (i + 1) = UInt8.ofNat (j + 1)) : i = j := by
  have equal := congrArg UInt8.toNat same
  rw [hkdf_counters_exact width length i positive admitted useI,
    hkdf_counters_exact width length j positive admitted useJ] at equal
  omega

def be32 (value : Nat) : Bytes :=
  [UInt8.ofNat (value / 16777216), UInt8.ofNat (value / 65536),
    UInt8.ofNat (value / 256), UInt8.ofNat value]

def readBe32 : Bytes → Nat
  | [a, b, c, d] => a.toNat * 16777216 + b.toNat * 65536 + c.toNat * 256 + d.toNat
  | _ => 0

theorem be32_roundtrip (value : Nat) (valid : value < 4294967296) :
    readBe32 (be32 value) = value := by
  simp only [readBe32, be32, UInt8.toNat_ofNat']
  change value / 16777216 % 256 * 16777216 + value / 65536 % 256 * 65536 +
    value / 256 % 256 * 256 + value % 256 = value
  omega

theorem pbkdf2_counter_exact (width length index : Nat) (positive : 0 < width)
    (admitted : length ≤ 4294967295 * width) (used : index < blocksNeeded width length) :
    readBe32 (be32 (index + 1)) = index + 1 := by
  have count := blocks_bound width length 4294967295 positive admitted
  exact be32_roundtrip (index + 1) (by omega)

theorem pbkdf2_counters_injective (width length i j : Nat) (positive : 0 < width)
    (admitted : length ≤ 4294967295 * width) (useI : i < blocksNeeded width length)
    (useJ : j < blocksNeeded width length)
    (same : be32 (i + 1) = be32 (j + 1)) : i = j := by
  have equal := congrArg readBe32 same
  rw [pbkdf2_counter_exact width length i positive admitted useI,
    pbkdf2_counter_exact width length j positive admitted useJ] at equal
  omega

def xorBytes (left right : Bytes) : Bytes := List.zipWith (· ^^^ ·) left right

def hmac (width : Nat) (digest : Bytes → Bytes) (key message : Bytes) : Bytes :=
  let block := normalizedKey width digest key
  let inner := digest (xorBytes block (List.replicate width 0x36) ++ message)
  digest (xorBytes block (List.replicate width 0x5c) ++ inner)

theorem hmac_long_key_equivalence (hash : Hash) (digest : Bytes → Bytes)
    (digestWidth : ∀ key, (digest key).length = hash.outputBytes)
    (key message : Bytes) (long : hash.blockBytes < key.length) :
    hmac hash.blockBytes digest key message = hmac hash.blockBytes digest (digest key) message := by
  unfold hmac
  rw [normalize_long_key hash digest digestWidth key long]

def uSequence (prf : Bytes → Bytes) : Nat → Bytes → List Bytes
  | 0, _ => []
  | extra + 1, previous =>
    let current := prf previous
    current :: uSequence prf extra current

def foldIterations (prf : Bytes → Bytes) : Nat → Bytes → Bytes → Bytes
  | 0, _, accumulated => accumulated
  | extra + 1, previous, accumulated =>
    let current := prf previous
    foldIterations prf extra current (xorBytes accumulated current)

theorem iteration_fold (prf : Bytes → Bytes) (extra : Nat) (previous accumulated : Bytes) :
    foldIterations prf extra previous accumulated =
      (uSequence prf extra previous).foldl xorBytes accumulated := by
  induction extra generalizing previous accumulated with
  | zero => rfl
  | succ extra ih => simp [foldIterations, uSequence, ih]

def pbkdf2Block (prf : Bytes → Bytes) (salt : Bytes) (index extra : Nat) : Bytes :=
  let first := prf (salt ++ be32 index)
  foldIterations prf extra first first

theorem pbkdf2_block_refines (prf : Bytes → Bytes) (salt : Bytes) (index extra : Nat) :
    pbkdf2Block prf salt index extra =
      let first := prf (salt ++ be32 index)
      (uSequence prf extra first).foldl xorBytes first := by
  exact iteration_fold _ _ _ _

theorem iteration_width (prf : Bytes → Bytes) (width : Nat)
    (uniform : ∀ input, (prf input).length = width) (extra : Nat)
    (previous accumulated : Bytes) (sized : accumulated.length = width) :
    (foldIterations prf extra previous accumulated).length = width := by
  induction extra generalizing previous accumulated with
  | zero => exact sized
  | succ extra ih =>
    apply ih
    simp [xorBytes, sized, uniform]

theorem pbkdf2_block_width (prf : Bytes → Bytes) (width : Nat)
    (uniform : ∀ input, (prf input).length = width) (salt : Bytes) (index extra : Nat) :
    (pbkdf2Block prf salt index extra).length = width :=
  iteration_width prf width uniform extra _ _ (uniform _)

def pbkdf2Derive (prf : Bytes → Bytes) (salt : Bytes) (width length rounds : Nat) : Bytes :=
  ((List.range (blocksNeeded width length)).flatMap (fun index =>
    pbkdf2Block prf salt (index + 1) (rounds - 1))).take length

theorem pbkdf2_output_width (prf : Bytes → Bytes) (salt : Bytes) (width length rounds : Nat)
    (positive : 0 < width) (uniform : ∀ input, (prf input).length = width) :
    (pbkdf2Derive prf salt width length rounds).length = length := by
  have expanded (indices : List Nat) :
      (indices.flatMap (fun index => pbkdf2Block prf salt (index + 1) (rounds - 1))).length =
        indices.length * width := by
    induction indices with
    | nil => simp
    | cons index tail ih =>
      simp [pbkdf2_block_width prf width uniform, ih, Nat.succ_mul, Nat.add_comm]
  simp [pbkdf2Derive, expanded, Nat.min_eq_left (blocks_cover width length positive)]

#print axioms hash_widths
#print axioms normalized_key_width
#print axioms normalize_long_key
#print axioms normalize_short_prefix
#print axioms empty_salt_equivalence
#print axioms blocks_cover
#print axioms blocks_bound
#print axioms expand_blocks_width
#print axioms expand_blocks_prefix
#print axioms hkdf_output_width
#print axioms hkdf_counters_exact
#print axioms hkdf_counters_injective
#print axioms be32_roundtrip
#print axioms pbkdf2_counter_exact
#print axioms pbkdf2_counters_injective
#print axioms hmac_long_key_equivalence
#print axioms iteration_fold
#print axioms pbkdf2_block_refines
#print axioms iteration_width
#print axioms pbkdf2_block_width
#print axioms pbkdf2_output_width

end Abc.Spec.Interop.Kdf

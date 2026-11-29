import Std
import SpongeFrames

namespace Abc.Spec.KeyDerivation

open Abc.Spec.SpongeProfiles (Byte Bytes Strength blocksFor blocksFor_capacity octets)
open Abc.Spec.SpongeProfiles.Frames (octets_length readOctets readOctets_octets)

inductive Digest where
  | sha256
  | sha384
  | sha512
  | sha3_256

def width : Digest → Nat
  | .sha256 | .sha3_256 => 32
  | .sha384 => 48
  | .sha512 => 64

def blockWidth : Digest → Nat
  | .sha256 => 64
  | .sha384 | .sha512 => 128
  | .sha3_256 => 136

inductive TlsHash where
  | sha256
  | sha384

def TlsHash.digest : TlsHash → Digest
  | .sha256 => .sha256
  | .sha384 => .sha384

def minimumKey : Strength → Nat
  | .s128 => 16
  | .s256 => 32

structure Primitives where
  hash : Digest → Bytes → Bytes
  hmac : Digest → Bytes → Bytes → Bytes
  kmac : Strength → Bytes → Bytes → Bytes → Nat → Bytes

structure OutputWidths (primitive : Primitives) : Prop where
  hash : ∀ d input, (primitive.hash d input).length = width d
  hmac : ∀ d key input, (primitive.hmac d key input).length = width d
  kmac : ∀ s key context label length, (primitive.kmac s key context label length).length = length

abbrev Block := Nat → Bytes → Bytes

/-- Evaluate exactly the requested number of blocks, carrying the previous full block. -/
def collect (block : Block) : Nat → Nat → Bytes → Bytes
  | 0, _, _ => []
  | n + 1, i, previous =>
    let next := block i previous
    next ++ collect block n (i + 1) next

def expand (digestWidth length : Nat) (block : Block) : Bytes :=
  (collect block (blocksFor digestWidth length) 1 []).take length

def counterInput (i : Nat) (fixedInfo : Bytes) : Bytes :=
  octets 4 i ++ fixedInfo

def oneStepInput (i : Nat) (secret info : Bytes) : Bytes :=
  octets 4 i ++ secret ++ info

def x963Input (i : Nat) (secret info : Bytes) : Bytes :=
  secret ++ octets 4 i ++ info

def effectiveSalt (digest : Digest) (salt : Bytes) : Bytes :=
  if salt.isEmpty then List.replicate (blockWidth digest) 0 else salt

def tlsPrefix : Bytes := [0x74, 0x6c, 0x73, 0x31, 0x33, 0x20]

def counted8 (value : Bytes) : Bytes :=
  BitVec.ofNat 8 value.length :: value

def tlsLabelFrame (length : Nat) (label context : Bytes) : Bytes :=
  octets 2 length ++ counted8 (tlsPrefix ++ label) ++ counted8 context

def tlsInput (i : Nat) (frame previous : Bytes) : Bytes :=
  previous ++ frame ++ [BitVec.ofNat 8 i]

def counterHmac (primitive : Primitives) (digest : Digest) (key fixedInfo : Bytes) (length : Nat) : Bytes :=
  expand (width digest) length fun i _ => primitive.hmac digest key (counterInput i fixedInfo)

def oneStep (primitive : Primitives) (digest : Digest) (secret info : Bytes) (length : Nat) : Bytes :=
  expand (width digest) length fun i _ => primitive.hash digest (oneStepInput i secret info)

def oneStepHmac (primitive : Primitives) (digest : Digest) (secret info salt : Bytes) (length : Nat) : Bytes :=
  expand (width digest) length fun i _ => primitive.hmac digest (effectiveSalt digest salt) (oneStepInput i secret info)

def x963 (primitive : Primitives) (digest : Digest) (secret info : Bytes) (length : Nat) : Bytes :=
  expand (width digest) length fun i _ => primitive.hash digest (x963Input i secret info)

def tlsExpand (primitive : Primitives) (hash : TlsHash) (secret label context : Bytes) (length : Nat) : Bytes :=
  let frame := tlsLabelFrame length label context
  expand (width hash.digest) length fun i previous => primitive.hmac hash.digest secret (tlsInput i frame previous)

def maxBytes : Nat := 0x1fffffff

abbrev valid (secret : Bytes) (length : Nat) : Prop :=
  secret ≠ [] ∧ 0 < length ∧ length ≤ maxBytes

abbrev tlsValid (hash : TlsHash) (secret label context : Bytes) (length : Nat) : Prop :=
  secret.length = width hash.digest ∧ 1 ≤ label.length ∧ label.length ≤ 249 ∧ context.length ≤ 255 ∧
    0 < length ∧ length ≤ 255 * width hash.digest

abbrev kmacValid (strength : Strength) (key : Bytes) (length : Nat) : Prop :=
  minimumKey strength ≤ key.length ∧ 0 < length ∧ length ≤ maxBytes

inductive Profile where
  | counter (digest : Digest)
  | onestep (digest : Digest)
  | onestepHmac (digest : Digest)
  | x963 (digest : Digest)
  | tls (hash : TlsHash)
  | kmac (strength : Strength)

def derive (primitive : Primitives) (profile : Profile) (secret info salt label : Bytes)
    (length : Nat) : Option Bytes :=
  match profile with
  | .counter digest => if valid secret length then some (counterHmac primitive digest secret info length) else none
  | .onestep digest => if valid secret length then some (oneStep primitive digest secret info length) else none
  | .onestepHmac digest => if valid secret length then some (oneStepHmac primitive digest secret info salt length) else none
  | .x963 digest => if valid secret length then some (x963 primitive digest secret info length) else none
  | .tls hash => if tlsValid hash secret label info length then some (tlsExpand primitive hash secret label info length) else none
  | .kmac strength => if kmacValid strength secret length then some (primitive.kmac strength secret info label length) else none

theorem width_positive (digest : Digest) : 0 < width digest := by
  cases digest <;> decide

theorem collect_length (block : Block) (size : Nat) (blocks index : Nat) (previous : Bytes)
    (fixed : ∀ i p, (block i p).length = size) :
    (collect block blocks index previous).length = size * blocks := by
  induction blocks generalizing index previous with
  | zero => simp [collect]
  | succ n ih =>
    simp only [collect, List.length_append, fixed, ih, Nat.mul_succ]
    omega

theorem expand_length (block : Block) (size length : Nat) (positive : 0 < size)
    (fixed : ∀ i p, (block i p).length = size) :
    (expand size length block).length = length := by
  simp only [expand, List.length_take, collect_length block size _ _ _ fixed]
  exact Nat.min_eq_left (blocksFor_capacity size length positive)

theorem collect_prefix (block : Block) (size small large index : Nat) (previous : Bytes)
    (fixed : ∀ i p, (block i p).length = size) (ordered : small ≤ large) :
    (collect block large index previous).take (size * small) = collect block small index previous := by
  induction small generalizing large index previous with
  | zero => simp [collect]
  | succ small ih =>
    cases large with
    | zero => omega
    | succ large =>
      simp only [collect, List.take_append, fixed, Nat.mul_succ]
      rw [List.take_of_length_le]
      · have remaining : size * small + size - size = size * small := by omega
        rw [remaining, ih large _ _ (by omega)]
      · rw [fixed]
        omega

theorem expand_prefix (block : Block) (size small large : Nat) (positive : 0 < size)
    (fixed : ∀ i p, (block i p).length = size) (ordered : small ≤ large) :
    (expand size large block).take small = expand size small block := by
  have blockOrder : blocksFor size small ≤ blocksFor size large := by
    unfold blocksFor
    exact Nat.div_le_div_right (by omega)
  have fits : small ≤ size * blocksFor size small := blocksFor_capacity size small positive
  unfold expand
  rw [List.take_take, Nat.min_eq_left ordered]
  conv => rhs; rw [← collect_prefix block size _ _ 1 [] fixed blockOrder]
  rw [List.take_take, Nat.min_eq_left fits]

theorem derive_length (primitive : Primitives) (widths : OutputWidths primitive)
    (profile : Profile) (secret info salt label : Bytes) (length : Nat) (output : Bytes)
    (success : derive primitive profile secret info salt label length = some output) :
    output.length = length := by
  cases profile <;> simp only [derive] at success <;> split at success <;> try contradiction
  all_goals
    injection success with exactOutput
    rw [← exactOutput]
  · exact expand_length _ _ _ (width_positive _) (fun _ _ => widths.hmac _ _ _)
  · exact expand_length _ _ _ (width_positive _) (fun _ _ => widths.hash _ _)
  · exact expand_length _ _ _ (width_positive _) (fun _ _ => widths.hmac _ _ _)
  · exact expand_length _ _ _ (width_positive _) (fun _ _ => widths.hash _ _)
  · exact expand_length _ _ _ (width_positive _) (fun _ _ => widths.hmac _ _ _)
  · exact widths.kmac _ _ _ _ _

theorem counterHmac_prefix (primitive : Primitives) (widths : OutputWidths primitive) (digest : Digest)
    (key fixedInfo : Bytes) (small large : Nat) (ordered : small ≤ large) :
    (counterHmac primitive digest key fixedInfo large).take small = counterHmac primitive digest key fixedInfo small :=
  expand_prefix _ _ _ _ (width_positive _) (fun _ _ => widths.hmac _ _ _) ordered

theorem oneStep_prefix (primitive : Primitives) (widths : OutputWidths primitive) (digest : Digest)
    (secret info : Bytes) (small large : Nat) (ordered : small ≤ large) :
    (oneStep primitive digest secret info large).take small = oneStep primitive digest secret info small :=
  expand_prefix _ _ _ _ (width_positive _) (fun _ _ => widths.hash _ _) ordered

theorem oneStepHmac_prefix (primitive : Primitives) (widths : OutputWidths primitive) (digest : Digest)
    (secret info salt : Bytes) (small large : Nat) (ordered : small ≤ large) :
    (oneStepHmac primitive digest secret info salt large).take small =
      oneStepHmac primitive digest secret info salt small :=
  expand_prefix _ _ _ _ (width_positive _) (fun _ _ => widths.hmac _ _ _) ordered

theorem x963_prefix (primitive : Primitives) (widths : OutputWidths primitive) (digest : Digest)
    (secret info : Bytes) (small large : Nat) (ordered : small ≤ large) :
    (x963 primitive digest secret info large).take small = x963 primitive digest secret info small :=
  expand_prefix _ _ _ _ (width_positive _) (fun _ _ => widths.hash _ _) ordered

theorem encoded_lane_counter_bounds (digest : Digest) (length i : Nat)
    (bounded : length ≤ maxBytes) (used : i < blocksFor (width digest) length) :
    1 ≤ i + 1 ∧ i + 1 < 256 ^ 4 := by
  cases digest <;> simp only [width, blocksFor, maxBytes] at bounded used <;> omega

theorem encoded_tls_counter_bounds (hash : TlsHash) (length i : Nat)
    (bounded : length ≤ 255 * width hash.digest) (used : i < blocksFor (width hash.digest) length) :
    1 ≤ i + 1 ∧ i + 1 < 256 := by
  cases hash <;> simp only [TlsHash.digest, width, blocksFor] at bounded used <;> omega

theorem lane_counter_encodes (digest : Digest) (length i : Nat)
    (bounded : length ≤ maxBytes) (used : i < blocksFor (width digest) length) :
    readOctets (octets 4 (i + 1)) = i + 1 :=
  readOctets_octets (encoded_lane_counter_bounds digest length i bounded used).2

theorem tls_counter_encodes (hash : TlsHash) (length i : Nat)
    (bounded : length ≤ 255 * width hash.digest) (used : i < blocksFor (width hash.digest) length) :
    (BitVec.ofNat 8 (i + 1)).toNat = i + 1 := by
  simp only [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (encoded_tls_counter_bounds hash length i bounded used).2]

theorem counterFrame_counter (i : Nat) (fixedInfo : Bytes) (fits : i < 256 ^ 4) :
    readOctets ((counterInput i fixedInfo).take 4) = i := by
  simpa [counterInput] using readOctets_octets fits

theorem oneStepFrame_secret_info (i : Nat) (secret info : Bytes) :
    (oneStepInput i secret info).drop 4 = secret ++ info := by
  simp [oneStepInput, List.append_assoc]

theorem x963Frame_counter (i : Nat) (secret info : Bytes) (fits : i < 256 ^ 4) :
    readOctets (((x963Input i secret info).drop secret.length).take 4) = i := by
  simpa [x963Input, List.append_assoc] using readOctets_octets fits

theorem default_salt_is_hash_block (digest : Digest) :
    effectiveSalt digest [] = List.replicate (blockWidth digest) 0 := rfl

theorem supplied_salt_is_unchanged (digest : Digest) (salt : Bytes) (nonempty : salt ≠ []) :
    effectiveSalt digest salt = salt := by
  cases salt with
  | nil => contradiction
  | cons first rest => rfl

theorem oneStepHmac_default_salt (primitive : Primitives) (digest : Digest)
    (secret info : Bytes) (length : Nat) :
    oneStepHmac primitive digest secret info [] length =
      oneStepHmac primitive digest secret info (List.replicate (blockWidth digest) 0) length := by
  cases digest <;> rfl

theorem tls_output_length_fits_encoding (hash : TlsHash) (length : Nat)
    (validLength : length ≤ 255 * width hash.digest) : length < 256 ^ 2 := by
  cases hash <;> simp only [TlsHash.digest, width] at validLength <;> omega

theorem tlsFrame_length (length : Nat) (label context : Bytes) :
    (tlsLabelFrame length label context).length = 10 + label.length + context.length := by
  simp [tlsLabelFrame, counted8, tlsPrefix]
  omega

def readCounted8 : Bytes → Option (Bytes × Bytes)
  | [] => none
  | size :: rest =>
    if size.toNat ≤ rest.length then some (rest.take size.toNat, rest.drop size.toNat) else none

theorem readCounted8_roundtrip (value rest : Bytes) (fits : value.length < 256) :
    readCounted8 (counted8 value ++ rest) = some (value, rest) := by
  have decoded : (BitVec.ofNat 8 value.length).toNat = value.length := by
    simpa using Nat.mod_eq_of_lt fits
  simp [counted8, readCounted8, decoded]

def readTlsLabelFrame (frame : Bytes) : Option (Nat × Bytes × Bytes) := do
  let (prefixed, rest) ← readCounted8 (frame.drop 2)
  let (context, remainder) ← readCounted8 rest
  if prefixed.take 6 = tlsPrefix ∧ remainder = [] then
    some (readOctets (frame.take 2), prefixed.drop 6, context)
  else none

theorem tlsFrame_roundtrip (length : Nat) (label context : Bytes)
    (lengthFits : length < 256 ^ 2) (labelFits : label.length ≤ 249) (contextFits : context.length ≤ 255) :
    readTlsLabelFrame (tlsLabelFrame length label context) = some (length, label, context) := by
  have prefixedFits : (tlsPrefix ++ label).length < 256 := by
    simp [tlsPrefix]
    omega
  have dropLength : (tlsLabelFrame length label context).drop 2 = counted8 (tlsPrefix ++ label) ++ counted8 context := by
    simp [tlsLabelFrame]
  have takeLength : (tlsLabelFrame length label context).take 2 = octets 2 length := by
    simp [tlsLabelFrame]
  have takePrefix : (tlsPrefix ++ label).take 6 = tlsPrefix := by
    change (tlsPrefix ++ label).take tlsPrefix.length = tlsPrefix
    exact List.take_append_length
  have dropPrefix : (tlsPrefix ++ label).drop 6 = label := by
    change (tlsPrefix ++ label).drop tlsPrefix.length = label
    exact List.drop_left
  have readContext : readCounted8 (counted8 context) = some (context, []) := by
    simpa only [List.append_nil] using readCounted8_roundtrip context [] (by omega)
  simp [readTlsLabelFrame, dropLength, takeLength, readCounted8_roundtrip _ _ prefixedFits, readContext,
    takePrefix, dropPrefix, readOctets_octets lengthFits]

theorem tlsFrame_binds_length (first second : Nat) (label context : Bytes)
    (firstFits : first < 256 ^ 2) (secondFits : second < 256 ^ 2) (different : first ≠ second) :
    tlsLabelFrame first label context ≠ tlsLabelFrame second label context := by
  intro same
  have head (length : Nat) : (tlsLabelFrame length label context).take 2 = octets 2 length := by
    simp [tlsLabelFrame]
  have prefixes := congrArg (fun frame : Bytes => readOctets (frame.take 2)) same
  change readOctets ((tlsLabelFrame first label context).take 2) =
    readOctets ((tlsLabelFrame second label context).take 2) at prefixes
  rw [head, head, readOctets_octets firstFits, readOctets_octets secondFits] at prefixes
  exact different prefixes

def blockTrace (block : Block) : Nat → Nat → Bytes → List Bytes
  | 0, _, _ => []
  | count + 1, counter, previous =>
    let next := block counter previous
    next :: blockTrace block count (counter + 1) next

def blockAt (block : Block) (start : Nat) (seed : Bytes) : Nat → Bytes
  | 0 => block start seed
  | i + 1 => block (start + i + 1) (blockAt block start seed i)

theorem trace_collect (block : Block) (count start : Nat) (seed : Bytes) :
    (blockTrace block count start seed).flatten = collect block count start seed := by
  induction count generalizing start seed with
  | zero => rfl
  | succ count ih => simp only [blockTrace, List.flatten_cons, ih, collect]

theorem blockAt_shift (block : Block) (start : Nat) (seed : Bytes) (i : Nat) :
    blockAt block (start + 1) (block start seed) i = blockAt block start seed (i + 1) := by
  induction i with
  | zero => rfl
  | succ i ih =>
    simp only [blockAt, ih]
    congr 1
    omega

theorem trace_at (block : Block) (count start : Nat) (seed : Bytes) (i : Nat) (inTrace : i < count) :
    (blockTrace block count start seed)[i]? = some (blockAt block start seed i) := by
  induction count generalizing start seed i with
  | zero => omega
  | succ count ih =>
    cases i with
    | zero => rfl
    | succ i =>
      simp only [blockTrace, List.getElem?_cons_succ]
      rw [ih _ _ i (by omega), blockAt_shift]

theorem tls_trace_block (primitive : Primitives) (hash : TlsHash) (key frame : Bytes) (count i : Nat)
    (inTrace : i + 1 < count) :
    let makeBlock := fun counter previous => primitive.hmac hash.digest key (tlsInput counter frame previous)
    (blockTrace makeBlock count 1 [])[i + 1]? =
      some (primitive.hmac hash.digest key (tlsInput (i + 2) frame (blockAt makeBlock 1 [] i))) := by
  dsimp only
  rw [trace_at _ _ _ _ _ inTrace, blockAt]
  have exactCounter : 1 + i + 1 = i + 2 := by omega
  rw [exactCounter]

theorem tls_chain_emits_first_and_second (primitive : Primitives) (hash : TlsHash) (key frame : Bytes) :
    let first := primitive.hmac hash.digest key (frame ++ [1])
    let second := primitive.hmac hash.digest key (first ++ frame ++ [2])
    collect (fun i previous => primitive.hmac hash.digest key (tlsInput i frame previous)) 2 1 [] = first ++ second := by
  simp [collect, tlsInput]

theorem kmac_minimum_key (primitive : Primitives) (strength : Strength) (key label context : Bytes)
    (length : Nat) (short : key.length < minimumKey strength) :
    derive primitive (.kmac strength) key context [] label length = none := by
  simp [derive, Nat.not_le.mpr short]

theorem kmac_commits_to_fixed_output (primitive : Primitives) (strength : Strength) (key label context : Bytes)
    (length : Nat) (validInputs : kmacValid strength key length) :
    derive primitive (.kmac strength) key context [] label length = some (primitive.kmac strength key context label length) := by
  simp [derive, validInputs]

theorem kmac_frame_binds_length (strength : Strength) (key context : Bytes) (first second : Nat)
    (firstFits : first ≤ maxBytes) (secondFits : second ≤ maxBytes) (different : first ≠ second) :
    SpongeProfiles.kmacFrame (SpongeProfiles.rate strength) key context (8 * first) ≠
      SpongeProfiles.kmacFrame (SpongeProfiles.rate strength) key context (8 * second) := by
  have byteWidth (length : Nat) (fits : length ≤ maxBytes) :
      SpongeProfiles.encodedWidth (8 * length) < 256 := by
    have bound : 8 * length < 2 ^ 64 := by unfold maxBytes at fits; omega
    have width := SpongeProfiles.Frames.bounded_encodedWidth bound
    omega
  intro equal
  have suffixes := congrArg SpongeProfiles.Frames.readRight equal
  unfold SpongeProfiles.kmacFrame at suffixes
  rw [SpongeProfiles.Frames.readRight_encode _ _ (byteWidth first firstFits),
    SpongeProfiles.Frames.readRight_encode _ _ (byteWidth second secondFits)] at suffixes
  have lengths : 8 * first = 8 * second := by simpa using suffixes
  omega

#print axioms derive_length
#print axioms counterHmac_prefix
#print axioms oneStep_prefix
#print axioms oneStepHmac_prefix
#print axioms x963_prefix
#print axioms encoded_lane_counter_bounds
#print axioms encoded_tls_counter_bounds
#print axioms lane_counter_encodes
#print axioms tls_counter_encodes
#print axioms oneStepHmac_default_salt
#print axioms tlsFrame_roundtrip
#print axioms tlsFrame_binds_length
#print axioms trace_collect
#print axioms tls_trace_block
#print axioms tls_chain_emits_first_and_second
#print axioms kmac_commits_to_fixed_output
#print axioms kmac_frame_binds_length

end Abc.Spec.KeyDerivation

import Std
import KeccakRound

namespace Abc.Spec.SpongeProfiles

abbrev Byte := BitVec 8
abbrev Bytes := List Byte

inductive Strength where
  | s128
  | s256

def rate : Strength → Nat
  | .s128 => 168
  | .s256 => 136

def chainingSize : Strength → Nat
  | .s128 => 32
  | .s256 => 64

def encodedWidth (value : Nat) : Nat :=
  (value.log2 + 8) / 8

def octets (width value : Nat) : Bytes :=
  List.ofFn fun (i : Fin width) => BitVec.ofNat 8 (value / 256 ^ (width - 1 - i.val))

def leftEncode (value : Nat) : Bytes :=
  BitVec.ofNat 8 (encodedWidth value) :: octets (encodedWidth value) value

def rightEncode (value : Nat) : Bytes :=
  octets (encodedWidth value) value ++ [BitVec.ofNat 8 (encodedWidth value)]

def lengthEncode (value : Nat) : Bytes :=
  if value = 0 then [0] else rightEncode value

def encodeString (bytes : Bytes) : Bytes :=
  leftEncode (8 * bytes.length) ++ bytes

def bytepad (width : Nat) (bytes : Bytes) : Bytes :=
  let prefixed := leftEncode width ++ bytes
  prefixed ++ List.replicate ((width - prefixed.length % width) % width) 0

def kmacFrame (rate : Nat) (key message : Bytes) (outBits : Nat) : Bytes :=
  bytepad rate (encodeString key) ++ message ++ rightEncode outBits

def tupleFrame (items : List Bytes) (outBits : Nat) : Bytes :=
  (items.map encodeString).flatten ++ rightEncode outBits

def asciiBytes (name : String) : Bytes :=
  name.toUTF8.toList.map fun byte => BitVec.ofNat 8 byte.toNat

def splitBlocksAux (width : Nat) : Nat → Bytes → List Bytes
  | 0, _ => []
  | _ + 1, [] => []
  | fuel + 1, input => input.take width :: splitBlocksAux width fuel (input.drop width)

def splitBlocks (width : Nat) (input : Bytes) : List Bytes :=
  splitBlocksAux width input.length input

def finalPad (width : Nat) (suffix : Byte) (input : Bytes) : Bytes :=
  let fill := width - 1 - input.length % width
  if fill = 0 then input ++ [suffix ||| 0x80]
  else input ++ [suffix] ++ List.replicate (fill - 1) 0 ++ [0x80]

def blocksFor (width length : Nat) : Nat :=
  (length + width - 1) / width

def squeezeBlocks {σ α : Type} (extract : σ → List α) (step : σ → σ) : Nat → σ → List α
  | 0, _ => []
  | n + 1, state => extract state ++ squeezeBlocks extract step n (step state)

def squeeze {σ : Type} (width : Nat) (extract : σ → Bytes) (step : σ → σ)
    (length : Nat) (state : σ) : Bytes :=
  (squeezeBlocks extract step (blocksFor width length) state).take length

abbrev KeccakVector := Vector KeccakRound.Lane 25

def keccakRound (state : KeccakVector) (index : KeccakRound.RoundIndex) : KeccakVector :=
  Vector.ofFn (KeccakRound.tableRound state.get index)

def keccakRounds (short : Bool) : List KeccakRound.RoundIndex :=
  if short then (List.finRange 24).drop 12 else List.finRange 24

def keccakP (short : Bool) (state : KeccakVector) : KeccakVector :=
  (keccakRounds short).foldl keccakRound state

def keccakXor (strength : Strength) (state : KeccakVector) (block : Array Byte) : KeccakVector :=
  Vector.ofFn fun lane =>
    if lane.val < rate strength / 8 then
      state.get lane ^^^ KeccakRound.packLE 8 (fun byte => block[8 * lane.val + byte]!)
    else state.get lane

def keccakOutput (strength : Strength) (state : KeccakVector) : Bytes :=
  List.ofFn fun (byte : Fin (rate strength)) =>
    (state.get (Fin.ofNat 25 (byte.val / 8))).extractLsb' (8 * (byte.val % 8)) 8

def keccakState (strength : Strength) (short : Bool) (suffix : Byte) (input : Bytes) : KeccakVector :=
  (splitBlocks (rate strength) (finalPad (rate strength) suffix input)).foldl
    (fun state block => keccakP short (keccakXor strength state block.toArray)) (Vector.replicate 25 0)

def keccak (strength : Strength) (short : Bool) (suffix : Byte) (input : Bytes) (length : Nat) : Bytes :=
  squeeze (rate strength) (keccakOutput strength) (keccakP short) length (keccakState strength short suffix input)

def cshake (strength : Strength) (input name custom : Bytes) (length : Nat) : Bytes :=
  if name.isEmpty && custom.isEmpty then keccak strength false 0x1f input length
  else keccak strength false 0x04
    (bytepad (rate strength) (encodeString name ++ encodeString custom) ++ input) length

def kmac (strength : Strength) (xof : Bool) (key message custom : Bytes) (length : Nat) : Bytes :=
  cshake strength (kmacFrame (rate strength) key message (if xof then 0 else 8 * length))
    (asciiBytes "KMAC") custom length

def tuplehash (strength : Strength) (xof : Bool) (items : List Bytes) (custom : Bytes) (length : Nat) : Bytes :=
  cshake strength (tupleFrame items (if xof then 0 else 8 * length))
    (asciiBytes "TupleHash") custom length

def parallelFrame (strength : Strength) (message : Bytes) (width outBits : Nat) : Bytes :=
  let blocks := splitBlocks width message
  let values := blocks.map fun block => keccak strength false 0x1f block (chainingSize strength)
  leftEncode width ++ values.flatten ++ rightEncode blocks.length ++ rightEncode outBits

def parallelhash (strength : Strength) (xof : Bool) (message : Bytes) (width : Nat)
    (custom : Bytes) (length : Nat) : Option Bytes :=
  if width = 0 ∨ 256 ^ 255 ≤ width then none
  else some (cshake strength (parallelFrame strength message width (if xof then 0 else 8 * length))
    (asciiBytes "ParallelHash") custom length)

def turboshake (strength : Strength) (message : Bytes) (domain length : Nat) : Option Bytes :=
  if domain = 0 ∨ 0x7f < domain ∨ length = 0 then none
  else some (keccak strength true (BitVec.ofNat 8 domain) message length)

def kangarooFrame (strength : Strength) (message custom : Bytes) : Byte × Bytes :=
  let payload := message ++ custom ++ lengthEncode custom.length
  if payload.length ≤ 8192 then (0x07, payload)
  else
    let rootChunk := payload.take 8192
    let leaves := splitBlocks 8192 (payload.drop 8192)
    let values := leaves.map fun leaf => keccak strength true 0x0b leaf (chainingSize strength)
    (0x06, rootChunk ++ [3, 0, 0, 0, 0, 0, 0, 0] ++ values.flatten ++ lengthEncode leaves.length ++ [0xff, 0xff])

def kangaroo (strength : Strength) (message custom : Bytes) (length : Nat) : Option Bytes :=
  if length = 0 then none
  else
    let (domain, frame) := kangarooFrame strength message custom
    some (keccak strength true domain frame length)

structure AsconWords (α : Type) where
  x0 : α
  x1 : α
  x2 : α
  x3 : α
  x4 : α
  deriving DecidableEq

abbrev AsconState := AsconWords (BitVec 64)

def asconSubstitute (state : AsconState) : AsconState :=
  let a := state.x0 ^^^ state.x4
  let b := state.x1
  let c := state.x2 ^^^ b
  let d := state.x3
  let e := state.x4 ^^^ d
  let a' := a ^^^ (~~~b &&& c)
  let b' := b ^^^ (~~~c &&& d)
  let c' := c ^^^ (~~~d &&& e)
  let d' := d ^^^ (~~~e &&& a)
  let e' := e ^^^ (~~~a &&& b)
  ⟨a' ^^^ e', b' ^^^ a', ~~~c', d' ^^^ c', e'⟩

def asconDiffuse (x : BitVec 64) (r₁ r₂ : Nat) : BitVec 64 :=
  x ^^^ x.rotateRight r₁ ^^^ x.rotateRight r₂

def asconLinear (s : AsconState) : AsconState :=
  ⟨asconDiffuse s.x0 19 28, asconDiffuse s.x1 61 39, asconDiffuse s.x2 1 6,
    asconDiffuse s.x3 10 17, asconDiffuse s.x4 7 41⟩

def asconRound (state : AsconState) (constant : BitVec 64) : AsconState :=
  asconLinear (asconSubstitute { state with x2 := state.x2 ^^^ constant })

def asconConstants : List (BitVec 64) :=
  [0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b]

def asconP (state : AsconState) : AsconState :=
  asconConstants.foldl asconRound state

def asconXor (state : AsconState) (block : Bytes) : AsconState :=
  let bytes := block.toArray
  { state with x0 := state.x0 ^^^ KeccakRound.packLE 8 (fun i => bytes[i]!) }

def asconOutput (state : AsconState) : Bytes :=
  List.ofFn fun (byte : Fin 8) => state.x0.extractLsb' (8 * byte.val) 8

def asconPad (message : Bytes) : Bytes :=
  message ++ [1] ++ List.replicate (7 - message.length % 8) 0

def asconState (iv : BitVec 64) (message : Bytes) : AsconState :=
  (splitBlocks 8 (asconPad message)).foldl (fun state block => asconP (asconXor state block))
    (asconP ⟨iv, 0, 0, 0, 0⟩)

def ascon (iv : BitVec 64) (message : Bytes) (length : Nat) : Bytes :=
  squeeze 8 asconOutput asconP length (asconState iv message)

def asconHash256 (message : Bytes) : Bytes :=
  ascon 0x0000080100cc0002 message 32

def asconXof128 (message : Bytes) (length : Nat) : Option Bytes :=
  if length = 0 then none else some (ascon 0x0000080000cc0003 message length)

def evaluate (profile : String) (message name custom key : Bytes) (items : List Bytes)
    (blockSize domain length : Nat) : Option Bytes :=
  match profile with
  | "cshake128" => some (cshake .s128 message name custom length)
  | "cshake256" => some (cshake .s256 message name custom length)
  | "kmac128" => some (kmac .s128 false key message custom length)
  | "kmac256" => some (kmac .s256 false key message custom length)
  | "kmacxof128" => some (kmac .s128 true key message custom length)
  | "kmacxof256" => some (kmac .s256 true key message custom length)
  | "tuplehash128" => some (tuplehash .s128 false items custom length)
  | "tuplehash256" => some (tuplehash .s256 false items custom length)
  | "tuplehashxof128" => some (tuplehash .s128 true items custom length)
  | "tuplehashxof256" => some (tuplehash .s256 true items custom length)
  | "parallelhash128" => parallelhash .s128 false message blockSize custom length
  | "parallelhash256" => parallelhash .s256 false message blockSize custom length
  | "parallelhashxof128" => parallelhash .s128 true message blockSize custom length
  | "parallelhashxof256" => parallelhash .s256 true message blockSize custom length
  | "turboshake128" => turboshake .s128 message domain length
  | "turboshake256" => turboshake .s256 message domain length
  | "kt128" => kangaroo .s128 message custom length
  | "kt256" => kangaroo .s256 message custom length
  | "ascon-hash256" => some (asconHash256 message)
  | "ascon-xof128" => asconXof128 message length
  | _ => none

theorem splitBlocksAux_reassemble (width fuel : Nat) (data : Bytes)
    (positive : 0 < width) (fits : data.length ≤ fuel) :
    (splitBlocksAux width fuel data).flatten = data := by
  induction fuel generalizing data with
  | zero =>
    have empty := List.length_eq_zero_iff.mp (Nat.eq_zero_of_le_zero fits)
    simp [splitBlocksAux, empty]
  | succ fuel ih =>
    cases data with
    | nil => rfl
    | cons head tail =>
      change (head :: tail : Bytes).take width ++
        (splitBlocksAux width fuel ((head :: tail : Bytes).drop width)).flatten = head :: tail
      rw [ih]
      · exact List.take_append_drop _ _
      · simp only [List.length_drop]
        simp only [List.length_cons] at fits ⊢
        omega

theorem splitBlocks_reassemble (width : Nat) (data : Bytes) (positive : 0 < width) :
    (splitBlocks width data).flatten = data :=
  splitBlocksAux_reassemble width data.length data positive (Nat.le_refl _)

theorem finalPad_preserves_input (width : Nat) (suffix : Byte) (input : Bytes) :
    (finalPad width suffix input).take input.length = input := by
  dsimp only [finalPad]
  split <;> simp [List.append_assoc]

theorem finalPad_is_aligned (width : Nat) (suffix : Byte) (input : Bytes)
    (positive : 0 < width) : (finalPad width suffix input).length % width = 0 := by
  have rem := Nat.mod_lt input.length positive
  have term := Nat.div_add_mod input.length width
  have size : (finalPad width suffix input).length = input.length + (width - input.length % width) := by
    dsimp only [finalPad]
    split <;> simp only [List.length_append, List.length_cons, List.length_nil, List.length_replicate] <;> omega
  rw [size]
  have aligned : input.length + (width - input.length % width) = width * (input.length / width + 1) := by
    rw [Nat.mul_add, Nat.mul_one]
    omega
  simp [aligned]

theorem splitBlocksAux_full (width fuel : Nat) (data block : Bytes) (aligned : data.length % width = 0)
    (member : block ∈ splitBlocksAux width fuel data) : block.length = width := by
  induction fuel generalizing data with
  | zero => simp [splitBlocksAux] at member
  | succ fuel ih =>
    cases data with
    | nil => simp [splitBlocksAux] at member
    | cons head tail =>
      have enough : width ≤ (head :: tail : Bytes).length := by
        by_cases fits : width ≤ (head :: tail : Bytes).length
        · exact fits
        · have short : (head :: tail : Bytes).length < width := by omega
          rw [Nat.mod_eq_of_lt short] at aligned
          simp at aligned
      simp only [splitBlocksAux, List.mem_cons] at member
      rcases member with first | rest
      · rw [first, List.length_take, Nat.min_eq_left enough]
      · apply ih ((head :: tail : Bytes).drop width) _ rest
        rw [List.length_drop]
        apply Nat.sub_mod_eq_zero_of_mod_eq
        rw [aligned, Nat.mod_self]

theorem keccak_padded_blocks_full (strength : Strength) (suffix : Byte) (input block : Bytes)
    (member : block ∈ splitBlocks (rate strength) (finalPad (rate strength) suffix input)) :
    block.length = rate strength := by
  apply splitBlocksAux_full _ _ _ _ _ member
  apply finalPad_is_aligned
  cases strength <;> decide

theorem ascon_padded_blocks_full (input block : Bytes)
    (member : block ∈ splitBlocks 8 (asconPad input)) : block.length = 8 := by
  apply splitBlocksAux_full _ _ _ _ _ member
  unfold asconPad
  simp only [List.length_append, List.length_cons, List.length_nil, List.length_replicate]
  omega

theorem vectorOfFn_get {α : Type} {n : Nat} (f : Fin n → α) (i : Fin n) :
    (Vector.ofFn f).get i = f i :=
  Vector.getElem_ofFn i.isLt

theorem keccakRound_get (state : KeccakVector) (index : KeccakRound.RoundIndex) :
    (keccakRound state index).get = KeccakRound.tableRound state.get index := by
  funext lane
  exact vectorOfFn_get _ lane

theorem keccak_fold_matches (rounds : List KeccakRound.RoundIndex) (state : KeccakVector) :
    (rounds.foldl keccakRound state).get = KeccakRound.runRounds KeccakRound.tableRound rounds state.get := by
  induction rounds generalizing state with
  | nil => rfl
  | cons index rest ih =>
    simp only [List.foldl_cons, ih, keccakRound_get, KeccakRound.runRounds]

theorem keccakP_reference (short : Bool) (state : KeccakVector) :
    (keccakP short state).get =
      KeccakRound.runRounds KeccakRound.referenceRound (keccakRounds short) state.get := by
  rw [keccakP, keccak_fold_matches, KeccakRound.all_rounds_match]

theorem keccakP_bits (short : Bool) (state : KeccakVector) :
    KeccakRound.bitsOf (keccakP short state).get = (keccakRounds short).foldl
      KeccakRound.bitRound (KeccakRound.bitsOf state.get) := by
  rw [keccakP, keccak_fold_matches, KeccakRound.round_sequence_bits]

theorem keccak_last_twelve_indices :
    (keccakRounds true).map Fin.val = [12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23] := by decide

theorem keccak_last_twelve_bits (state : KeccakVector) :
    KeccakRound.bitsOf (keccakP true state).get = ((List.finRange 24).drop 12).foldl
      KeccakRound.bitRound (KeccakRound.bitsOf state.get) :=
  keccakP_bits true state

def keccakXorBits (strength : Strength) (state : KeccakRound.BitState) (block : Array Byte) :
    KeccakRound.BitState :=
  fun lane bit =>
    if lane.val < rate strength / 8 then
      state lane bit ^^ (block[8 * lane.val + bit.val / 8]!).getLsbD (bit.val % 8)
    else state lane bit

theorem keccakXor_bits (strength : Strength) (state : KeccakVector) (block : Array Byte) :
    KeccakRound.bitsOf (keccakXor strength state block).get =
      keccakXorBits strength (KeccakRound.bitsOf state.get) block := by
  funext lane bit
  by_cases within : lane.val < rate strength / 8
  · simp only [KeccakRound.bitsOf, keccakXor, keccakXorBits, vectorOfFn_get,
      within, if_true, BitVec.getLsbD_xor]
    rw [KeccakRound.packed_bit 8 _ _ bit.isLt]
  · simp only [KeccakRound.bitsOf, keccakXor, keccakXorBits, vectorOfFn_get, within, if_false]

def keccakAbsorbBits (strength : Strength) (short : Bool) (state : KeccakRound.BitState)
    (block : Bytes) : KeccakRound.BitState :=
  (keccakRounds short).foldl KeccakRound.bitRound (keccakXorBits strength state block.toArray)

theorem keccakAbsorb_blocks_bits (strength : Strength) (short : Bool) (blocks : List Bytes)
    (state : KeccakVector) :
    KeccakRound.bitsOf (blocks.foldl
      (fun state block => keccakP short (keccakXor strength state block.toArray)) state).get =
      blocks.foldl (keccakAbsorbBits strength short) (KeccakRound.bitsOf state.get) := by
  induction blocks generalizing state with
  | nil => rfl
  | cons block tail ih =>
    simp only [List.foldl_cons, ih, keccakAbsorbBits, keccakP_bits, keccakXor_bits]

theorem keccakState_bits (strength : Strength) (short : Bool) (suffix : Byte) (input : Bytes) :
    KeccakRound.bitsOf (keccakState strength short suffix input).get =
      (splitBlocks (rate strength) (finalPad (rate strength) suffix input)).foldl
        (keccakAbsorbBits strength short) (fun _ _ => false) := by
  unfold keccakState
  rw [keccakAbsorb_blocks_bits]
  have zeroBits : KeccakRound.bitsOf (Vector.replicate 25 0).get = (fun _ _ => false) := by
    funext lane bit
    have zeroLane : (Vector.replicate 25 0 : KeccakVector).get lane = 0 :=
      Vector.getElem_replicate lane.isLt
    simp only [KeccakRound.bitsOf, zeroLane]
    exact BitVec.getLsbD_zero
  rw [zeroBits]

theorem squeezeBlocks_length {σ : Type} (width : Nat) (extract : σ → Bytes) (step : σ → σ)
    (blockWidth : ∀ state, (extract state).length = width) (blocks : Nat) (initial : σ) :
    (squeezeBlocks extract step blocks initial).length = width * blocks := by
  induction blocks generalizing initial with
  | zero => simp [squeezeBlocks]
  | succ blocks ih =>
    simp only [squeezeBlocks, List.length_append, blockWidth, ih, Nat.mul_succ]
    omega

theorem blocksFor_capacity (width length : Nat) (positive : 0 < width) :
    length ≤ width * blocksFor width length := by
  have remainder := Nat.mod_lt (length + width - 1) positive
  have total := Nat.div_add_mod (length + width - 1) width
  unfold blocksFor
  omega

theorem squeeze_length {σ : Type} (width : Nat) (extract : σ → Bytes) (step : σ → σ)
    (positive : 0 < width) (blockWidth : ∀ state, (extract state).length = width)
    (length : Nat) (initial : σ) :
    (squeeze width extract step length initial).length = length := by
  simp only [squeeze, List.length_take, squeezeBlocks_length width extract step blockWidth]
  exact Nat.min_eq_left (blocksFor_capacity width length positive)

theorem squeezeBlocks_take {σ : Type} (width : Nat) (extract : σ → Bytes) (step : σ → σ)
    (blockWidth : ∀ state, (extract state).length = width) (small large : Nat) (initial : σ)
    (ordered : small ≤ large) :
    (squeezeBlocks extract step large initial).take (width * small) =
      squeezeBlocks extract step small initial := by
  induction small generalizing large initial with
  | zero => simp [squeezeBlocks]
  | succ small ih =>
    cases large with
    | zero => omega
    | succ large =>
      simp only [squeezeBlocks, List.take_append, blockWidth, Nat.mul_succ]
      rw [List.take_of_length_le]
      · have remaining : width * small + width - width = width * small := by omega
        rw [remaining, ih large _ (by omega)]
      · rw [blockWidth]
        omega

theorem squeeze_prefix {σ : Type} (width : Nat) (extract : σ → Bytes) (step : σ → σ)
    (positive : 0 < width) (blockWidth : ∀ state, (extract state).length = width)
    (small large : Nat) (initial : σ) (ordered : small ≤ large) :
    (squeeze width extract step large initial).take small = squeeze width extract step small initial := by
  have blockOrder : blocksFor width small ≤ blocksFor width large := by
    unfold blocksFor
    exact Nat.div_le_div_right (by omega)
  have fits : small ≤ width * blocksFor width small := blocksFor_capacity width small positive
  unfold squeeze
  rw [List.take_take, Nat.min_eq_left ordered]
  conv => rhs; rw [← squeezeBlocks_take width extract step blockWidth _ _ initial blockOrder]
  rw [List.take_take, Nat.min_eq_left fits]

theorem keccak_length (strength : Strength) (short : Bool) (suffix : Byte) (input : Bytes)
    (length : Nat) : (keccak strength short suffix input length).length = length := by
  unfold keccak
  apply squeeze_length
  · cases strength <;> decide
  · intro state
    simp [keccakOutput]

theorem keccak_prefix (strength : Strength) (short : Bool) (suffix : Byte) (input : Bytes)
    (small large : Nat) (ordered : small ≤ large) :
    (keccak strength short suffix input large).take small = keccak strength short suffix input small := by
  unfold keccak
  apply squeeze_prefix
  · cases strength <;> decide
  · intro state
    simp [keccakOutput]
  · exact ordered

theorem cshake_shake_fallback (strength : Strength) (input : Bytes) (length : Nat) :
    cshake strength input [] [] length = keccak strength false 0x1f input length := rfl

theorem cshake_length (strength : Strength) (message name custom : Bytes) (length : Nat) :
    (cshake strength message name custom length).length = length := by
  unfold cshake
  split <;> apply keccak_length

theorem cshake_prefix (strength : Strength) (message name custom : Bytes) (small large : Nat)
    (ordered : small ≤ large) :
    (cshake strength message name custom large).take small = cshake strength message name custom small := by
  unfold cshake
  split <;> exact keccak_prefix _ _ _ _ _ _ ordered

theorem kmac_length (strength : Strength) (xof : Bool) (key message custom : Bytes) (length : Nat) :
    (kmac strength xof key message custom length).length = length := by
  unfold kmac
  exact cshake_length _ _ _ _ _

theorem kmacXof_prefix (strength : Strength) (key message custom : Bytes) (small large : Nat)
    (ordered : small ≤ large) :
    (kmac strength true key message custom large).take small = kmac strength true key message custom small := by
  simp only [kmac, if_true]
  exact cshake_prefix _ _ _ _ _ _ ordered

theorem tuplehash_length (strength : Strength) (xof : Bool) (items : List Bytes) (custom : Bytes)
    (length : Nat) : (tuplehash strength xof items custom length).length = length := by
  unfold tuplehash
  exact cshake_length _ _ _ _ _

theorem tuplehashXof_prefix (strength : Strength) (items : List Bytes) (custom : Bytes)
    (small large : Nat) (ordered : small ≤ large) :
    (tuplehash strength true items custom large).take small = tuplehash strength true items custom small := by
  simp only [tuplehash, if_true]
  exact cshake_prefix _ _ _ _ _ _ ordered

theorem parallelhash_length (strength : Strength) (xof : Bool) (message : Bytes) (width : Nat)
    (custom : Bytes) (length : Nat) (output : Bytes)
    (success : parallelhash strength xof message width custom length = some output) : output.length = length := by
  unfold parallelhash at success
  split at success
  · contradiction
  · injection success with exactOutput
    rw [← exactOutput]
    apply cshake_length

theorem parallelhashXof_prefix (strength : Strength) (message : Bytes) (width : Nat)
    (custom : Bytes) (small large : Nat) (ordered : small ≤ large) :
    (parallelhash strength true message width custom large).map (List.take small) =
      parallelhash strength true message width custom small := by
  unfold parallelhash
  split
  · rfl
  · simp only [if_true, Option.map_some]
    rw [cshake_prefix _ _ _ _ _ _ ordered]

theorem turboshake_length (strength : Strength) (message : Bytes) (domain length : Nat) (output : Bytes)
    (success : turboshake strength message domain length = some output) : output.length = length := by
  unfold turboshake at success
  split at success
  · contradiction
  · injection success with exactOutput
    rw [← exactOutput]
    apply keccak_length

theorem turboshake_prefix (strength : Strength) (message : Bytes) (domain small large : Nat)
    (positive : 0 < small) (ordered : small ≤ large) :
    (turboshake strength message domain large).map (List.take small) =
      turboshake strength message domain small := by
  have notZeroSmall : small ≠ 0 := by omega
  have notZeroLarge : large ≠ 0 := by omega
  simp only [turboshake, notZeroSmall, notZeroLarge, or_false]
  split
  · rfl
  · simp only [Option.map_some]
    rw [keccak_prefix _ _ _ _ _ _ ordered]

theorem kangaroo_domain (strength : Strength) (message custom : Bytes) :
    (kangarooFrame strength message custom).1 =
      if (message ++ custom ++ lengthEncode custom.length).length ≤ 8192 then 0x07 else 0x06 := by
  by_cases short : (message ++ custom ++ lengthEncode custom.length).length ≤ 8192
  · simp only [kangarooFrame, short, if_true]
  · simp only [kangarooFrame, short, if_false]

theorem kangaroo_length (strength : Strength) (message custom : Bytes) (length : Nat) (output : Bytes)
    (success : kangaroo strength message custom length = some output) : output.length = length := by
  unfold kangaroo at success
  split at success
  · contradiction
  · injection success with exactOutput
    rw [← exactOutput]
    apply keccak_length

theorem kangaroo_prefix (strength : Strength) (message custom : Bytes) (small large : Nat)
    (positive : 0 < small) (ordered : small ≤ large) :
    (kangaroo strength message custom large).map (List.take small) = kangaroo strength message custom small := by
  have notZeroSmall : small ≠ 0 := by omega
  have notZeroLarge : large ≠ 0 := by omega
  simp only [kangaroo, notZeroSmall, notZeroLarge, if_false, Option.map_some]
  rw [keccak_prefix _ _ _ _ _ _ ordered]

theorem ascon_length (iv : BitVec 64) (message : Bytes) (length : Nat) :
    (ascon iv message length).length = length := by
  unfold ascon
  apply squeeze_length
  · decide
  · intro state
    simp [asconOutput]

theorem asconHash256_length (message : Bytes) : (asconHash256 message).length = 32 :=
  ascon_length _ _ _

theorem asconXof128_length (message output : Bytes) (length : Nat)
    (success : asconXof128 message length = some output) : output.length = length := by
  unfold asconXof128 at success
  split at success
  · contradiction
  · injection success with exactOutput
    rw [← exactOutput]
    exact ascon_length _ _ _

theorem asconXof128_prefix (message : Bytes) (small large : Nat)
    (positive : 0 < small) (ordered : small ≤ large) :
    (asconXof128 message large).map (List.take small) = asconXof128 message small := by
  have notZeroSmall : small ≠ 0 := by omega
  have notZeroLarge : large ≠ 0 := by omega
  simp only [asconXof128, notZeroSmall, notZeroLarge, if_false, Option.map_some, ascon]
  congr 1
  apply squeeze_prefix
  · decide
  · intro state
    simp [asconOutput]
  · exact ordered

abbrev AsconBits := AsconWords (Fin 64 → Bool)

def asconBits (s : AsconState) : AsconBits :=
  ⟨fun z => s.x0.getLsbD z.val, fun z => s.x1.getLsbD z.val, fun z => s.x2.getLsbD z.val,
    fun z => s.x3.getLsbD z.val, fun z => s.x4.getLsbD z.val⟩

def asconSbox (s : AsconWords Bool) : AsconWords Bool :=
  let a := s.x0 ^^ s.x4
  let b := s.x1
  let c := s.x2 ^^ b
  let d := s.x3
  let e := s.x4 ^^ d
  let a' := a ^^ (!b && c)
  let b' := b ^^ (!c && d)
  let c' := c ^^ (!d && e)
  let d' := d ^^ (!e && a)
  let e' := e ^^ (!a && b)
  ⟨a' ^^ e', b' ^^ a', !c', d' ^^ c', e'⟩

def asconSubSlice (s : AsconBits) (z : Fin 64) : AsconWords Bool :=
  asconSbox ⟨s.x0 z, s.x1 z, s.x2 z, s.x3 z, s.x4 z⟩

-- NIST SP 800-232, Table 6.
def asconSboxTable : Vector Nat 32 :=
  #v[0x04, 0x0b, 0x1f, 0x14, 0x1a, 0x15, 0x09, 0x02,
     0x1b, 0x05, 0x08, 0x12, 0x1d, 0x03, 0x06, 0x1c,
     0x1e, 0x13, 0x07, 0x0e, 0x00, 0x0d, 0x11, 0x18,
     0x10, 0x0c, 0x01, 0x19, 0x16, 0x0a, 0x0f, 0x17]

def asconSboxIndex (value : Nat) : Nat :=
  let y := asconSbox ⟨value.testBit 4, value.testBit 3, value.testBit 2, value.testBit 1, value.testBit 0⟩
  16 * y.x0.toNat + 8 * y.x1.toNat + 4 * y.x2.toNat + 2 * y.x3.toNat + y.x4.toNat

theorem ascon_sbox_matches_table :
    ∀ value : Fin 32, asconSboxIndex value.val = asconSboxTable.get value := by decide

-- NIST SP 800-232, Table 12.
theorem ascon_hash_initial_state :
    asconP ⟨0x0000080100cc0002, 0, 0, 0, 0⟩ =
      ⟨0x9b1e5494e934d681, 0x4bc3a01e333751d2, 0xae65396c6b34b81a, 0x3c7fd4a4d56a4db3, 0x1a5c464906c5976d⟩ := by
  decide

theorem ascon_xof_initial_state :
    asconP ⟨0x0000080000cc0003, 0, 0, 0, 0⟩ =
      ⟨0xda82ce768d9447eb, 0xcc7ce6c75f1ef969, 0xe7508fd780085631, 0x0ee0ea53416b58cc, 0xe0547524db6f0bde⟩ := by
  decide

def asconSubstituteBits (s : AsconBits) : AsconBits :=
  ⟨fun z => (asconSubSlice s z).x0, fun z => (asconSubSlice s z).x1, fun z => (asconSubSlice s z).x2,
    fun z => (asconSubSlice s z).x3, fun z => (asconSubSlice s z).x4⟩

theorem ascon_substitute_bits (state : AsconState) :
    asconBits (asconSubstitute state) = asconSubstituteBits (asconBits state) := by
  simp only [asconSubstitute, asconBits, asconSubstituteBits, asconSubSlice, asconSbox]
  congr 1 <;> funext z <;>
    simp only [BitVec.getLsbD_xor, BitVec.getLsbD_and, BitVec.getLsbD_not, z.isLt, decide_true, Bool.true_and]

def asconDiffuseBits (word : Fin 64 → Bool) (r₁ r₂ : Nat) (z : Fin 64) : Bool :=
  word z ^^ word (Fin.ofNat 64 (z.val + r₁)) ^^ word (Fin.ofNat 64 (z.val + r₂))

theorem ascon_rotate_bit (word : BitVec 64) (rotation : Nat) (z : Fin 64) (fits : rotation < 64) :
    (word.rotateRight rotation).getLsbD z.val = word.getLsbD (Fin.ofNat 64 (z.val + rotation)).val := by
  have bound := z.isLt
  by_cases beforeWrap : z.val < 64 - rotation
  · have same : (z.val + rotation) % 64 = rotation + z.val := by omega
    simp only [BitVec.getLsbD_rotateRight, Nat.mod_eq_of_lt fits, beforeWrap,
      decide_true, cond_true, Fin.ofNat, same]
  · have same : (z.val + rotation) % 64 = z.val - (64 - rotation) := by omega
    simp only [BitVec.getLsbD_rotateRight, Nat.mod_eq_of_lt fits, beforeWrap,
      decide_false, cond_false, bound, decide_true, Bool.true_and, Fin.ofNat, same]

theorem ascon_diffuse_bits (word : BitVec 64) (r₁ r₂ : Nat) (z : Fin 64)
    (first : r₁ < 64) (second : r₂ < 64) :
    (asconDiffuse word r₁ r₂).getLsbD z.val =
      asconDiffuseBits (fun index => word.getLsbD index.val) r₁ r₂ z := by
  simp only [asconDiffuse, asconDiffuseBits, BitVec.getLsbD_xor, ascon_rotate_bit _ _ _ first,
    ascon_rotate_bit _ _ _ second]

def asconLinearBits (s : AsconBits) : AsconBits :=
  ⟨asconDiffuseBits s.x0 19 28, asconDiffuseBits s.x1 61 39, asconDiffuseBits s.x2 1 6,
    asconDiffuseBits s.x3 10 17, asconDiffuseBits s.x4 7 41⟩

theorem ascon_linear_bits (state : AsconState) :
    asconBits (asconLinear state) = asconLinearBits (asconBits state) := by
  simp only [asconBits, asconLinear, asconLinearBits]
  congr 1 <;> funext z <;> exact ascon_diffuse_bits _ _ _ z (by decide) (by decide)

def asconRoundBits (s : AsconBits) (constant : BitVec 64) : AsconBits :=
  asconLinearBits (asconSubstituteBits { s with x2 := fun z => s.x2 z ^^ constant.getLsbD z.val })

theorem ascon_round_bits (state : AsconState) (constant : BitVec 64) :
    asconBits (asconRound state constant) = asconRoundBits (asconBits state) constant := by
  rw [asconRound, ascon_linear_bits, ascon_substitute_bits]
  simp only [asconRoundBits, asconBits, BitVec.getLsbD_xor]

theorem ascon_rounds_bits (rounds : List (BitVec 64)) (state : AsconState) :
    asconBits (rounds.foldl asconRound state) = rounds.foldl asconRoundBits (asconBits state) := by
  induction rounds generalizing state with
  | nil => rfl
  | cons round rest ih =>
    simp only [List.foldl_cons, ih, ascon_round_bits]

theorem ascon_p12_bits (state : AsconState) :
    asconBits (asconP state) = asconConstants.foldl asconRoundBits (asconBits state) :=
  ascon_rounds_bits asconConstants state

abbrev ByteBits := Fin 8 → Bool

def byteBits (byte : Byte) : ByteBits :=
  fun bit => byte.getLsbD bit.val

theorem squeezeBlocks_refines {σ τ α β : Type} (stateBits : σ → τ) (elementBits : α → β)
    (extract : σ → List α) (extractBits : τ → List β) (step : σ → σ) (stepBits : τ → τ)
    (extractMatches : ∀ state, (extract state).map elementBits = extractBits (stateBits state))
    (stepMatches : ∀ state, stateBits (step state) = stepBits (stateBits state))
    (blocks : Nat) (state : σ) :
    (squeezeBlocks extract step blocks state).map elementBits =
      squeezeBlocks extractBits stepBits blocks (stateBits state) := by
  induction blocks generalizing state with
  | zero => rfl
  | succ blocks ih =>
    simp only [squeezeBlocks, List.map_append, extractMatches, ih, stepMatches]

def keccakOutputBits (strength : Strength) (state : KeccakRound.BitState) : List ByteBits :=
  List.ofFn fun (byte : Fin (rate strength)) bit =>
    state (Fin.ofNat 25 (byte.val / 8)) (Fin.ofNat 64 (8 * (byte.val % 8) + bit.val))

theorem keccakOutput_bits (strength : Strength) (state : KeccakVector) :
    (keccakOutput strength state).map byteBits =
      keccakOutputBits strength (KeccakRound.bitsOf state.get) := by
  simp only [keccakOutput, keccakOutputBits, List.map_ofFn]
  congr 1
  funext byte bit
  have within : 8 * (byte.val % 8) + bit.val < 64 := by have bound := bit.isLt; omega
  simp [byteBits, KeccakRound.bitsOf, bit.isLt, Fin.ofNat, Nat.mod_eq_of_lt within]

def keccakPermutationBits (short : Bool) (state : KeccakRound.BitState) : KeccakRound.BitState :=
  (keccakRounds short).foldl KeccakRound.bitRound state

theorem keccak_squeeze_bits (strength : Strength) (short : Bool) (blocks : Nat) (state : KeccakVector) :
    (squeezeBlocks (keccakOutput strength) (keccakP short) blocks state).map byteBits =
      squeezeBlocks (keccakOutputBits strength) (keccakPermutationBits short) blocks
        (KeccakRound.bitsOf state.get) :=
  squeezeBlocks_refines (fun state : KeccakVector => KeccakRound.bitsOf state.get) byteBits
    (keccakOutput strength) (keccakOutputBits strength) (keccakP short) (keccakPermutationBits short)
    (keccakOutput_bits strength) (keccakP_bits short) blocks state

theorem keccak_model_bits (strength : Strength) (short : Bool) (suffix : Byte) (input : Bytes)
    (length : Nat) :
    (keccak strength short suffix input length).map byteBits =
      (squeezeBlocks (keccakOutputBits strength) (keccakPermutationBits short) (blocksFor (rate strength) length)
        ((splitBlocks (rate strength) (finalPad (rate strength) suffix input)).foldl
          (keccakAbsorbBits strength short) (fun _ _ => false))).take length := by
  simp only [keccak, squeeze, List.map_take, keccak_squeeze_bits, keccakState_bits]

def asconPermutationBits (state : AsconBits) : AsconBits :=
  asconConstants.foldl asconRoundBits state

def asconXorBits (state : AsconBits) (block : Bytes) : AsconBits :=
  let bytes := block.toArray
  { state with x0 := fun bit => state.x0 bit ^^ (bytes[bit.val / 8]!).getLsbD (bit.val % 8) }

theorem asconXor_bits (state : AsconState) (block : Bytes) :
    asconBits (asconXor state block) = asconXorBits (asconBits state) block := by
  simp only [asconBits, asconXor, asconXorBits, BitVec.getLsbD_xor]
  congr 1
  funext bit
  rw [KeccakRound.packed_bit 8 _ _ bit.isLt]

theorem asconAbsorb_blocks_bits (blocks : List Bytes) (state : AsconState) :
    asconBits (blocks.foldl (fun state block => asconP (asconXor state block)) state) =
      blocks.foldl (fun state block => asconPermutationBits (asconXorBits state block)) (asconBits state) := by
  induction blocks generalizing state with
  | nil => rfl
  | cons block tail ih =>
    simp only [List.foldl_cons, ih, asconPermutationBits, ascon_p12_bits, asconXor_bits]

def asconOutputBits (state : AsconBits) : List ByteBits :=
  List.ofFn fun (byte : Fin 8) bit => state.x0 (Fin.ofNat 64 (8 * byte.val + bit.val))

theorem asconOutput_bits (state : AsconState) :
    (asconOutput state).map byteBits = asconOutputBits (asconBits state) := by
  simp only [asconOutput, asconOutputBits, List.map_ofFn]
  congr 1
  funext byte bit
  have within : 8 * byte.val + bit.val < 64 := by have b := byte.isLt; have i := bit.isLt; omega
  simp [byteBits, asconBits, bit.isLt, Fin.ofNat, Nat.mod_eq_of_lt within, BitVec.getLsbD_eq_getElem, within]

theorem ascon_squeeze_bits (blocks : Nat) (state : AsconState) :
    (squeezeBlocks asconOutput asconP blocks state).map byteBits =
      squeezeBlocks asconOutputBits asconPermutationBits blocks (asconBits state) :=
  squeezeBlocks_refines asconBits byteBits asconOutput asconOutputBits asconP asconPermutationBits
    asconOutput_bits ascon_p12_bits blocks state

theorem ascon_model_bits (iv : BitVec 64) (message : Bytes) (length : Nat) :
    (ascon iv message length).map byteBits =
      (squeezeBlocks asconOutputBits asconPermutationBits (blocksFor 8 length)
        ((splitBlocks 8 (asconPad message)).foldl
          (fun state block => asconPermutationBits (asconXorBits state block))
          (asconPermutationBits (asconBits ⟨iv, 0, 0, 0, 0⟩)))).take length := by
  simp only [ascon, squeeze, asconState, List.map_take, ascon_squeeze_bits, asconAbsorb_blocks_bits,
    asconPermutationBits, ascon_p12_bits]

#print axioms splitBlocks_reassemble
#print axioms finalPad_is_aligned
#print axioms keccak_padded_blocks_full
#print axioms ascon_padded_blocks_full
#print axioms keccakP_reference
#print axioms keccak_last_twelve_bits
#print axioms keccak_model_bits
#print axioms cshake_shake_fallback
#print axioms kmacXof_prefix
#print axioms tuplehashXof_prefix
#print axioms parallelhashXof_prefix
#print axioms turboshake_prefix
#print axioms kangaroo_domain
#print axioms kangaroo_prefix
#print axioms ascon_sbox_matches_table
#print axioms ascon_hash_initial_state
#print axioms ascon_xof_initial_state
#print axioms ascon_p12_bits
#print axioms ascon_model_bits
#print axioms asconHash256_length
#print axioms asconXof128_prefix

end Abc.Spec.SpongeProfiles

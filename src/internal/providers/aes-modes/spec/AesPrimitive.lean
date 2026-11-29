import Aes256Block

namespace Abc.Spec.AesPrimitive

open Abc.Spec

abbrev Block := BitVec 128
abbrev Word := Aes256.Block.Word
abbrev State := Aes256.Block.State

inductive Variant where
  | aes128
  | aes192
  | aes256

def Variant.words : Variant → Nat
  | .aes128 => 4
  | .aes192 => 6
  | .aes256 => 8

def Variant.rounds : Variant → Nat
  | .aes128 => 10
  | .aes192 => 12
  | .aes256 => 14

abbrev Key (variant : Variant) := Fin variant.words → Word
abbrev Schedule (variant : Variant) := Fin (variant.rounds + 1) → State

-- FIPS 197 § 5.2. The extra SubWord at position four applies only to Nk > 6.
def expandWord (nk : Nat) (words : List Word) : Word :=
  let index := words.length
  let previous := Aes256.Block.getWord words (index - 1)
  let transformed :=
    if index % nk = 0 then
      Aes256.Block.wordXor (Aes256.Block.subWord (Aes256.Block.rotWord previous))
        (Aes256.Block.scheduleRconWord (Aes256.Block.rconPower ((index - 1) / nk)))
    else if nk > 6 ∧ index % nk = 4 then Aes256.Block.subWord previous
    else previous
  Aes256.Block.wordXor (Aes256.Block.getWord words (index - nk)) transformed

def expand (nk : Nat) : Nat → List Word → List Word
  | 0, words => words
  | count + 1, words => expand nk count (words ++ [expandWord nk words])

private theorem expand_length (nk count : Nat) (words : List Word) :
    (expand nk count words).length = words.length + count := by
  induction count generalizing words with
  | zero => simp [expand]
  | succ count ih =>
    simp only [expand, ih, List.length_append, List.length_singleton]
    omega

def expandedWords (variant : Variant) (key : Key variant) : List Word :=
  expand variant.words (4 * (variant.rounds + 1) - variant.words) (List.ofFn key)

theorem expandedWords_length (variant : Variant) (key : Key variant) :
    (expandedWords variant key).length = 4 * (variant.rounds + 1) := by
  cases variant <;> simp [expandedWords, expand_length, Variant.words, Variant.rounds]

def schedule (variant : Variant) (key : Key variant) : Schedule variant :=
  let words := expandedWords variant key
  fun round column => Aes256.Block.getWord words (4 * round.val + column.val)

theorem schedule_word_in_range (variant : Variant) (key : Key variant)
    (round : Fin (variant.rounds + 1)) (column : Fin 4) :
    4 * round.val + column.val < (expandedWords variant key).length := by
  rw [expandedWords_length]
  have := round.isLt
  have := column.isLt
  omega

private theorem expand_eq_aes256 (count : Nat) (words : List Word) :
    expand 8 count words = Aes256.Block.expandFips count words := by
  induction count generalizing words with
  | zero => rfl
  | succ count ih =>
    simp only [expand, Aes256.Block.expandFips, ih, expandWord, Aes256.Block.expandWord]
    simp

theorem schedule_eq_aes256 (key : Key .aes256) : schedule .aes256 key = Aes256.Block.schedule key := by
  have expanded : expandedWords .aes256 key = Aes256.Block.expandedWords key :=
    expand_eq_aes256 52 (List.ofFn key)
  unfold schedule Aes256.Block.schedule Aes256.Block.roundKeys
  rw [expanded]
  rfl

def interiorKeys (variant : Variant) (keys : Schedule variant) : List State :=
  List.ofFn fun i : Fin (variant.rounds - 1) => keys ⟨i.val + 1, by have := i.isLt; omega⟩

def encryptState (variant : Variant) (keys : Schedule variant) (state : State) : State :=
  let initial := Aes256.Block.addRoundKey (keys ⟨0, Nat.zero_lt_succ _⟩) state
  let interior := (interiorKeys variant keys).foldl (fun state key => Aes256.Block.encryptRound key state) initial
  Aes256.Block.encryptFinal (keys ⟨variant.rounds, Nat.lt_succ_self _⟩) interior

def decryptState (variant : Variant) (keys : Schedule variant) (state : State) : State :=
  let final := Aes256.Block.decryptFinal (keys ⟨variant.rounds, Nat.lt_succ_self _⟩) state
  let interior := (interiorKeys variant keys).foldr Aes256.Block.decryptRound final
  Aes256.Block.addRoundKey (keys ⟨0, Nat.zero_lt_succ _⟩) interior

private theorem decryptInterior_encryptInterior (keys : List State) (state : State) :
    keys.foldr Aes256.Block.decryptRound (keys.foldl (fun state key => Aes256.Block.encryptRound key state) state) = state := by
  induction keys generalizing state with
  | nil => rfl
  | cons key keys ih =>
    simp only [List.foldl_cons, List.foldr_cons, ih, Aes256.Block.decryptRound_encryptRound]

theorem decryptState_encryptState (variant : Variant) (keys : Schedule variant) (state : State) :
    decryptState variant keys (encryptState variant keys state) = state := by
  simp only [encryptState, decryptState, Aes256.Block.decryptFinal_encryptFinal,
    decryptInterior_encryptInterior, Aes256.Block.addRoundKey_twice]

private def quad (a b c d : α) (index : Fin 4) : α :=
  match index.val with
  | 0 => a
  | 1 => b
  | 2 => c
  | _ => d

private def packFour {n : Nat} (words : Fin 4 → BitVec n) : BitVec ((n + n) + (n + n)) :=
  (words 0 ++ words 1) ++ (words 2 ++ words 3)

private def unpackFour {n : Nat} (value : BitVec ((n + n) + (n + n))) : Fin 4 → BitVec n :=
  let high := value.extractLsb' (n + n) (n + n)
  let low := value.extractLsb' 0 (n + n)
  quad (high.extractLsb' n n) (high.extractLsb' 0 n) (low.extractLsb' n n) (low.extractLsb' 0 n)

private theorem packFour_unpackFour {n : Nat} (value : BitVec ((n + n) + (n + n))) :
    packFour (unpackFour value) = value := by
  let high := value.extractLsb' (n + n) (n + n)
  let low := value.extractLsb' 0 (n + n)
  change ((high.extractLsb' n n ++ high.extractLsb' 0 n) ++
    (low.extractLsb' n n ++ low.extractLsb' 0 n)) = value
  rw [BitVec.extractLsb'_append_extractLsb', BitVec.extractLsb'_append_extractLsb']
  exact BitVec.extractLsb'_append_extractLsb'

private theorem unpackFour_packFour {n : Nat} (words : Fin 4 → BitVec n) :
    unpackFour (packFour words) = words := by
  apply Aes256.Block.word_ext
  all_goals simp [unpackFour, packFour, quad, BitVec.extractLsb'_append_eq_left, BitVec.extractLsb'_append_eq_right]

private def expandPacked (nk : Nat) : Nat → List (BitVec 32) → List (BitVec 32)
  | 0, words => words
  | count + 1, words =>
    let next := packFour (expandWord nk (words.map unpackFour))
    expandPacked nk count (words ++ [next])

private theorem expandPacked_refines (nk count : Nat) (words : List (BitVec 32)) :
    (expandPacked nk count words).map unpackFour = expand nk count (words.map unpackFour) := by
  induction count generalizing words with
  | zero => rfl
  | succ count ih =>
    simp only [expandPacked, ih, List.map_append, List.map_cons, List.map_nil, unpackFour_packFour, expand]

def evalSchedule (variant : Variant) (key : Key variant) : Schedule variant :=
  let count := 4 * (variant.rounds + 1) - variant.words
  let words := (expandPacked variant.words count ((List.ofFn key).map packFour)).map unpackFour
  fun round column => Aes256.Block.getWord words (4 * round.val + column.val)

theorem evalSchedule_refines (variant : Variant) (key : Key variant) :
    evalSchedule variant key = schedule variant key := by
  have initial : ((List.ofFn key).map packFour).map unpackFour = List.ofFn key := by
    simp [Function.comp_def, unpackFour_packFour]
  simp only [evalSchedule, schedule, expandPacked_refines, initial, expandedWords]

-- Consecutive wire bytes form one column, with the first byte at the high end.
def pack (state : State) : Block := packFour (fun column => packFour (state column))
def unpack (block : Block) : State := fun column => unpackFour (unpackFour block column)

theorem pack_unpack (block : Block) : pack (unpack block) = block := by
  simp only [pack, unpack, packFour_unpackFour]

theorem unpack_pack (state : State) : unpack (pack state) = state := by
  funext column
  simp only [unpack, pack, unpackFour_packFour]

def encrypt (variant : Variant) (keys : Schedule variant) (block : Block) : Block :=
  pack (encryptState variant keys (unpack block))

def decrypt (variant : Variant) (keys : Schedule variant) (block : Block) : Block :=
  pack (decryptState variant keys (unpack block))

private theorem evalEncryptInterior (keys : List State) (block : Block) :
    unpack (keys.foldl (fun block key => pack (Aes256.Block.encryptRound key (unpack block))) block) =
      keys.foldl (fun state key => Aes256.Block.encryptRound key state) (unpack block) := by
  induction keys generalizing block with
  | nil => rfl
  | cons key rest ih => simp only [List.foldl_cons, ih, unpack_pack]

private theorem evalDecryptInterior (keys : List State) (block : Block) :
    unpack (keys.foldr (fun key block => pack (Aes256.Block.decryptRound key (unpack block))) block) =
      keys.foldr Aes256.Block.decryptRound (unpack block) := by
  induction keys with
  | nil => rfl
  | cons key rest ih => simp only [List.foldr_cons, unpack_pack, ih]

-- Evaluate each intermediate state as a block. The extensional state functions
-- can otherwise recompute the preceding rounds each time a cell is read.
def evalEncrypt (variant : Variant) (keys : Schedule variant) (block : Block) : Block :=
  let initial := pack (Aes256.Block.addRoundKey (keys ⟨0, Nat.zero_lt_succ _⟩) (unpack block))
  let interior := (interiorKeys variant keys).foldl (fun block key =>
    pack (Aes256.Block.encryptRound key (unpack block))) initial
  pack (Aes256.Block.encryptFinal (keys ⟨variant.rounds, Nat.lt_succ_self _⟩) (unpack interior))

def evalDecrypt (variant : Variant) (keys : Schedule variant) (block : Block) : Block :=
  let final := pack (Aes256.Block.decryptFinal (keys ⟨variant.rounds, Nat.lt_succ_self _⟩) (unpack block))
  let interior := (interiorKeys variant keys).foldr (fun key block =>
    pack (Aes256.Block.decryptRound key (unpack block))) final
  pack (Aes256.Block.addRoundKey (keys ⟨0, Nat.zero_lt_succ _⟩) (unpack interior))

theorem evalEncrypt_refines (variant : Variant) (keys : Schedule variant) (block : Block) :
    evalEncrypt variant keys block = encrypt variant keys block := by
  simp only [evalEncrypt, encrypt, encryptState, evalEncryptInterior, unpack_pack]

theorem evalDecrypt_refines (variant : Variant) (keys : Schedule variant) (block : Block) :
    evalDecrypt variant keys block = decrypt variant keys block := by
  simp only [evalDecrypt, decrypt, decryptState, evalDecryptInterior, unpack_pack]

theorem decrypt_encrypt (variant : Variant) (keys : Schedule variant) (block : Block) :
    decrypt variant keys (encrypt variant keys block) = block := by
  simp only [encrypt, decrypt, unpack_pack, decryptState_encryptState, pack_unpack]

theorem encryptState_eq_aes256 (key : Key .aes256) (state : State) :
    encryptState .aes256 (schedule .aes256 key) state = Aes256.Block.encryptBlock key state := by
  rw [schedule_eq_aes256]
  rfl

theorem decryptState_eq_aes256 (key : Key .aes256) (state : State) :
    decryptState .aes256 (schedule .aes256 key) state = Aes256.Block.decryptBlock key state := by
  rw [schedule_eq_aes256]
  rfl

#print axioms expandedWords_length
#print axioms schedule_word_in_range
#print axioms schedule_eq_aes256
#print axioms pack_unpack
#print axioms unpack_pack
#print axioms evalSchedule_refines
#print axioms evalEncrypt_refines
#print axioms evalDecrypt_refines
#print axioms decrypt_encrypt
#print axioms encryptState_eq_aes256
#print axioms decryptState_eq_aes256

end Abc.Spec.AesPrimitive

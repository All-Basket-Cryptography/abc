import Lean
import Aes256Byte

namespace Abc.Spec.Aes256.Block

abbrev Byte := Abc.Spec.Aes256.Byte
abbrev Word := Fin 4 → Byte
abbrev State := Fin 4 → Word
abbrev Key := Fin 8 → Word
abbrev Schedule := Fin 15 → State

-- FIPS 197 stores state bytes by column, then row.
def word (a b c d : Byte) (i : Fin 4) : Byte :=
  match i.val with
  | 0 => a
  | 1 => b
  | 2 => c
  | _ => d

private theorem fin_four (i : Fin 4) : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by
  simp only [Fin.ext_iff]
  omega

theorem word_ext {α : Sort u} {x y : Fin 4 → α} (a : x 0 = y 0) (b : x 1 = y 1) (c : x 2 = y 2) (d : x 3 = y 3) : x = y := by
  funext i
  rcases fin_four i with h | h | h | h <;> subst i <;> assumption

def wordXor (x y : Word) : Word := fun i => x i ^^^ y i

def subWord (x : Word) : Word := fun i => sbox (x i)

def rotWord (x : Word) : Word := fun i => x ⟨(i.val + 1) % 4, by omega⟩

def rconPower : Nat → Byte
  | 0 => 1
  | n + 1 => mulX (rconPower n)

def scheduleRconWord (value : Byte) : Word := word value 0 0 0

def getWord (words : List Word) (index : Nat) : Word := words[index]?.getD (fun _ => 0)

def expandWord (words : List Word) (rcon : Byte) : Word :=
  let index := words.length
  let previous := getWord words (index - 1)
  let transformed :=
    if index % 8 = 0 then wordXor (subWord (rotWord previous)) (scheduleRconWord rcon)
    else if index % 8 = 4 then subWord previous
    else previous
  wordXor (getWord words (index - 8)) transformed

-- FIPS KEYEXPANSION, with Rcon indexed by the current expansion word.
def expandFips : Nat → List Word → List Word
  | 0, words => words
  | count + 1, words =>
    expandFips count (words ++ [expandWord words (rconPower ((words.length - 1) / 8))])

-- Executable source-shaped recurrence. The implementation advances Rcon only
-- after the words at indexes 8, 16, ..., 56.
def expandWithRcon : Nat → List Word → Byte → List Word
  | 0, words, _ => words
  | count + 1, words, rcon =>
    expandWithRcon count (words ++ [expandWord words rcon])
      (if words.length % 8 = 0 then mulX rcon else rcon)

theorem expandFips_length (count : Nat) (words : List Word) :
    (expandFips count words).length = words.length + count := by
  induction count generalizing words with
  | zero => simp [expandFips]
  | succ count ih => simp only [expandFips, ih, List.length_append, List.length_singleton]; omega

theorem expandWithRcon_refines (count : Nat) (words : List Word) (ready : 8 ≤ words.length) :
    expandWithRcon count words (rconPower ((words.length - 1) / 8)) = expandFips count words := by
  induction count generalizing words with
  | zero => rfl
  | succ count ih =>
    simp only [expandFips, expandWithRcon]
    have next : (if words.length % 8 = 0 then mulX (rconPower ((words.length - 1) / 8))
        else rconPower ((words.length - 1) / 8)) = rconPower (words.length / 8) := by
      by_cases boundary : words.length % 8 = 0
      · rw [if_pos boundary, show words.length / 8 = (words.length - 1) / 8 + 1 by omega, rconPower]
      · rw [if_neg boundary, show words.length / 8 = (words.length - 1) / 8 by omega]
    rw [next]
    let extended := words ++ [expandWord words (rconPower ((words.length - 1) / 8))]
    have length : extended.length = words.length + 1 := by simp [extended]
    have rconIndex : (extended.length - 1) / 8 = words.length / 8 := by rw [length]; omega
    change expandWithRcon count extended (rconPower (words.length / 8)) = expandFips count extended
    rw [← rconIndex]
    exact ih extended (by omega)

def expandedWords (key : Key) : List Word := expandFips 52 (List.ofFn key)

theorem expandedWords_length (key : Key) : (expandedWords key).length = 60 := by
  simp [expandedWords, expandFips_length]

def roundKeys (words : List Word) : Schedule :=
  fun round column => getWord words (4 * round.val + column.val)

def schedule (key : Key) : Schedule := roundKeys (expandedWords key)

def scheduleWithRcon (key : Key) : Schedule := roundKeys (expandWithRcon 52 (List.ofFn key) 1)

theorem scheduleWithRcon_refines (key : Key) : scheduleWithRcon key = schedule key := by
  have h := expandWithRcon_refines 52 (List.ofFn key) (by simp)
  simpa [scheduleWithRcon, schedule, expandedWords, rconPower] using congrArg roundKeys h

def addRoundKey (key state : State) : State := fun column => wordXor (state column) (key column)

theorem addRoundKey_twice (key state : State) : addRoundKey key (addRoundKey key state) = state := by
  funext column row
  simp [addRoundKey, wordXor, BitVec.xor_assoc]

def subBytes (state : State) : State := fun column row => sbox (state column row)

def inverseSubBytes (state : State) : State := fun column row => inverseSbox (state column row)

theorem inverseSbox_sbox (x : Byte) : inverseSbox (sbox x) = x := by
  simpa using (substitution_bijective x.toFin).1

theorem sbox_inverseSbox (x : Byte) : sbox (inverseSbox x) = x := by
  simpa using (substitution_bijective x.toFin).2

theorem inverseSubBytes_subBytes (state : State) : inverseSubBytes (subBytes state) = state := by
  funext column row
  exact inverseSbox_sbox (state column row)

def shiftRowsBy (direction : Nat) (state : State) : State :=
  fun column row => state ⟨(column.val + direction * row.val) % 4, by omega⟩ row

def shiftRows (state : State) : State := shiftRowsBy 1 state

def inverseShiftRows (state : State) : State := shiftRowsBy 3 state

theorem inverseShiftRows_shiftRows (state : State) : inverseShiftRows (shiftRows state) = state := by
  funext column row
  have correct : (⟨(((column.val + 3 * row.val) % 4) + row.val) % 4, by omega⟩ : Fin 4) = column := by
    apply Fin.ext
    change (((column.val + 3 * row.val) % 4) + row.val) % 4 = column.val
    have bound := column.isLt
    omega
  simpa [inverseShiftRows, shiftRows, shiftRowsBy] using congrArg (fun col => state col row) correct

def mixColumn (input : Word) : Word :=
  let a := input 0
  let b := input 1
  let c := input 2
  let d := input 3
  let times3 x := mulX x ^^^ x
  word (mulX a ^^^ times3 b ^^^ c ^^^ d)
       (a ^^^ mulX b ^^^ times3 c ^^^ d)
       (a ^^^ b ^^^ mulX c ^^^ times3 d)
       (times3 a ^^^ b ^^^ c ^^^ mulX d)

def times9 (x : Byte) : Byte := mulX (mulX (mulX x)) ^^^ x
def times11 (x : Byte) : Byte := mulX (mulX (mulX x)) ^^^ mulX x ^^^ x
def times13 (x : Byte) : Byte := mulX (mulX (mulX x)) ^^^ mulX (mulX x) ^^^ x
def times14 (x : Byte) : Byte := mulX (mulX (mulX x)) ^^^ mulX (mulX x) ^^^ mulX x

def inverseMixColumn (input : Word) : Word :=
  let a := input 0
  let b := input 1
  let c := input 2
  let d := input 3
  word (times14 a ^^^ times11 b ^^^ times13 c ^^^ times9 d)
       (times9 a ^^^ times14 b ^^^ times11 c ^^^ times13 d)
       (times13 a ^^^ times9 b ^^^ times14 c ^^^ times11 d)
       (times11 a ^^^ times13 b ^^^ times9 c ^^^ times14 d)

def inverseMixColumnWithParity (input : Word) : Word :=
  let a := input 0
  let b := input 1
  let c := input 2
  let d := input 3
  let even := mulX (mulX (a ^^^ c))
  let odd := mulX (mulX (b ^^^ d))
  mixColumn (word (a ^^^ even) (b ^^^ odd) (c ^^^ even) (d ^^^ odd))

def fieldDouble (x : Byte) : Byte :=
  if x.getLsbD 7 then (x <<< 1) ^^^ 0x1b else x <<< 1

private theorem mulX_table : ∀ i : Fin 256, let x := BitVec.ofNat 8 i.val; mulX x = fieldDouble x := by
  decide +kernel

private theorem xor_left_comm (a b c : Byte) : a ^^^ (b ^^^ c) = b ^^^ (a ^^^ c) := by
  rw [← BitVec.xor_assoc, BitVec.xor_comm a b, BitVec.xor_assoc]

theorem mulX_eq_fieldDouble (x : Byte) : mulX x = fieldDouble x := by
  simpa using mulX_table x.toFin

theorem mulX_linear (a b : Byte) : mulX (a ^^^ b) = mulX a ^^^ mulX b := by
  rw [mulX_eq_fieldDouble, mulX_eq_fieldDouble, mulX_eq_fieldDouble]
  have reduce (left right : Bool) (x y : Byte) :
      (if left ^^ right then (x ^^^ y) ^^^ 0x1b else x ^^^ y) =
        (if left then x ^^^ 0x1b else x) ^^^ (if right then y ^^^ 0x1b else y) := by
    cases left <;> cases right <;> simp [BitVec.xor_assoc, BitVec.xor_comm, xor_left_comm]
  unfold fieldDouble
  rw [BitVec.shiftLeft_xor_distrib, BitVec.getLsbD_xor]
  exact reduce (a.getLsbD 7) (b.getLsbD 7) (a <<< 1) (b <<< 1)

private theorem at0 (a b c d : Byte) : word a b c d 0 = a := rfl
private theorem at1 (a b c d : Byte) : word a b c d 1 = b := rfl
private theorem at2 (a b c d : Byte) : word a b c d 2 = c := rfl
private theorem at3 (a b c d : Byte) : word a b c d 3 = d := rfl

open Lean Elab Tactic Meta in
private partial def xorLeaves (expression : Expr) : List Expr :=
  if expression.isAppOfArity ``HXor.hXor 6 then
    let arguments := expression.getAppArgs
    xorLeaves arguments[4]! ++ xorLeaves arguments[5]!
  else [expression]

-- Group equal summands into pairs. Lean checks the rearrangement using
-- associativity and commutativity, then checks cancellation using x XOR x = 0.
open Lean Elab Tactic Meta in
elab "aes_cancel_xor_pairs" : tactic => do
  let goal ← getMainGoal
  goal.withContext do
    let some (_, left, right) := (← goal.getType).eq?
      | throwError "expected an XOR equality"
    let (_, pairs) := (xorLeaves left).foldl
      (fun (pending, pairs) atom =>
        if pending.contains atom then (pending.erase atom, atom :: pairs)
        else (atom :: pending, pairs)) (([] : List Expr), ([] : List Expr))
    let grouped ← pairs.foldrM (fun atom rest => do
      let pair ← mkAppM ``HXor.hXor #[atom, atom]
      mkAppM ``HXor.hXor #[pair, rest]) right
    let reorder ← mkFreshExprSyntheticOpaqueMVar (← mkEq left grouped)
    let cancel ← mkFreshExprSyntheticOpaqueMVar (← mkEq grouped right)
    goal.assign (← mkAppM ``Eq.trans #[reorder, cancel])
    replaceMainGoal [reorder.mvarId!, cancel.mvarId!]
macro "aes_normalize_field_xor " input:term : tactic => `(tactic|
  generalize mulX (mulX (mulX (mulX ($input 0)))) = a4 <;>
  generalize mulX (mulX (mulX (mulX ($input 1)))) = b4 <;>
  generalize mulX (mulX (mulX (mulX ($input 2)))) = c4 <;>
  generalize mulX (mulX (mulX (mulX ($input 3)))) = d4 <;>
  generalize mulX (mulX (mulX ($input 0))) = a3 <;>
  generalize mulX (mulX (mulX ($input 1))) = b3 <;>
  generalize mulX (mulX (mulX ($input 2))) = c3 <;>
  generalize mulX (mulX (mulX ($input 3))) = d3 <;>
  generalize mulX (mulX ($input 0)) = a2 <;>
  generalize mulX (mulX ($input 1)) = b2 <;>
  generalize mulX (mulX ($input 2)) = c2 <;>
  generalize mulX (mulX ($input 3)) = d2 <;>
  generalize mulX ($input 0) = a1 <;>
  generalize mulX ($input 1) = b1 <;>
  generalize mulX ($input 2) = c1 <;>
  generalize mulX ($input 3) = d1 <;>
  generalize $input 0 = a0 <;>
  generalize $input 1 = b0 <;>
  generalize $input 2 = c0 <;>
  generalize $input 3 = d0 <;>
  aes_cancel_xor_pairs <;> first | ac_rfl | simp only [BitVec.xor_self, BitVec.zero_xor])

set_option maxHeartbeats 1500000 in
theorem inverseMixColumnWithParity_refines (input : Word) : inverseMixColumnWithParity input = inverseMixColumn input := by
  apply word_ext <;> simp only [inverseMixColumnWithParity, inverseMixColumn, mixColumn, at0, at1, at2, at3,
    times9, times11, times13, times14, mulX_linear] <;> aes_normalize_field_xor input

set_option maxHeartbeats 1500000 in
theorem inverseMixColumn_mixColumn (input : Word) : inverseMixColumn (mixColumn input) = input := by
  apply word_ext <;> simp only [inverseMixColumn, mixColumn, at0, at1, at2, at3, times9, times11, times13, times14,
    mulX_linear] <;> aes_normalize_field_xor input

def mixColumns (state : State) : State := fun column => mixColumn (state column)

def inverseMixColumns (state : State) : State := fun column => inverseMixColumn (state column)

theorem inverseMixColumns_mixColumns (state : State) : inverseMixColumns (mixColumns state) = state := by
  funext column
  exact inverseMixColumn_mixColumn (state column)

def encryptRound (roundKey state : State) : State := addRoundKey roundKey (mixColumns (shiftRows (subBytes state)))

def decryptRound (roundKey state : State) : State :=
  inverseSubBytes (inverseShiftRows (inverseMixColumns (addRoundKey roundKey state)))

theorem decryptRound_encryptRound (roundKey state : State) : decryptRound roundKey (encryptRound roundKey state) = state := by
  rw [decryptRound, encryptRound, addRoundKey_twice, inverseMixColumns_mixColumns,
    inverseShiftRows_shiftRows, inverseSubBytes_subBytes]

def encryptFinal (roundKey state : State) : State := addRoundKey roundKey (shiftRows (subBytes state))

def decryptFinal (roundKey state : State) : State := inverseSubBytes (inverseShiftRows (addRoundKey roundKey state))

theorem decryptFinal_encryptFinal (roundKey state : State) : decryptFinal roundKey (encryptFinal roundKey state) = state := by
  rw [decryptFinal, encryptFinal, addRoundKey_twice, inverseShiftRows_shiftRows, inverseSubBytes_subBytes]

def interiorKeys (keys : Schedule) : List State :=
  List.ofFn (fun i : Fin 13 => keys ⟨i.val + 1, by omega⟩)

def encrypt (keys : Schedule) (state : State) : State :=
  encryptFinal (keys 14) ((interiorKeys keys).foldl (fun state key => encryptRound key state) (addRoundKey (keys 0) state))

def decrypt (keys : Schedule) (state : State) : State :=
  addRoundKey (keys 0) ((interiorKeys keys).foldr decryptRound (decryptFinal (keys 14) state))

private theorem decryptInterior_encryptInterior (keys : List State) (state : State) :
    keys.foldr decryptRound (keys.foldl (fun state key => encryptRound key state) state) = state := by
  induction keys generalizing state with
  | nil => rfl
  | cons key keys ih =>
    simp only [List.foldl_cons, List.foldr_cons, ih, decryptRound_encryptRound]

theorem decrypt_encrypt (keys : Schedule) (state : State) : decrypt keys (encrypt keys state) = state := by
  rw [decrypt, encrypt, decryptFinal_encryptFinal, decryptInterior_encryptInterior, addRoundKey_twice]

def encryptBlock (key : Key) (state : State) : State := encrypt (schedule key) state

def decryptBlock (key : Key) (state : State) : State := decrypt (schedule key) state

theorem decryptBlock_encryptBlock (key : Key) (state : State) : decryptBlock key (encryptBlock key state) = state :=
  decrypt_encrypt (schedule key) state

#print axioms expandedWords_length
#print axioms scheduleWithRcon_refines
#print axioms inverseSbox_sbox
#print axioms sbox_inverseSbox
#print axioms inverseMixColumnWithParity_refines
#print axioms inverseMixColumn_mixColumn
#print axioms decryptRound_encryptRound
#print axioms decryptBlock_encryptBlock

end Abc.Spec.Aes256.Block

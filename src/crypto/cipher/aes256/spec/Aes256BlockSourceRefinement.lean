import Aes256Block
import Aes256SboxTable
import Aes256BlockLlbc
import Aes256SourceRefinement

namespace Abc.Refine.Aes256.Block

open Abc Abc.Extracted
open Abc.Spec.Aes256.Block (Byte Word State Key Schedule)


private theorem source_mulX (x : Byte) : Extracted.Aes256.mulX x = Spec.Aes256.mulX x := rfl

private theorem source_square (x : Byte) : Extracted.Aes256.square x = Spec.Aes256.spreadSquare x := rfl

private theorem source_mul (a b : Byte) : Aes256Blocks.mul a b = Spec.Aes256.mul a b := rfl

private theorem source_inverse (x : Byte) : Aes256Blocks.inverse x = Spec.Aes256.inverse x := by
  simpa only [Aes256Blocks.inverse, Spec.Aes256.spreadInverse, source_mul, source_square] using
    Spec.Aes256.spread_inverse_matches x

private theorem source_sbox_algebra (x : Byte) : Aes256Blocks.sbox x = Spec.Aes256.sbox x := by
  simp only [Aes256Blocks.sbox, Spec.Aes256.sbox, source_inverse] <;> rfl

private theorem source_inverseSbox_algebra (x : Byte) : Aes256Blocks.inverseSbox x = Spec.Aes256.inverseSbox x := by
  simp only [Aes256Blocks.inverseSbox, Spec.Aes256.inverseSbox, source_inverse] <;> rfl

theorem source_sbox_refines_fips (x : Byte) : Aes256Blocks.sbox x = Spec.Aes256.fipsSbox x :=
  (source_sbox_algebra x).trans (Spec.Aes256.sbox_matches_fips x)

theorem source_inverseSbox_refines_fips (x : Byte) : Aes256Blocks.inverseSbox x = Spec.Aes256.fipsInverseSbox x :=
  (source_inverseSbox_algebra x).trans (Spec.Aes256.inverseSbox_matches_fips x)

private theorem source_subBytes : Aes256Blocks.subBytes = Spec.Aes256.Block.subBytes := by
  funext state column row
  exact source_sbox_algebra (state column row)

private theorem source_inverseSubBytes : Aes256Blocks.inverseSubBytes = Spec.Aes256.Block.inverseSubBytes := by
  funext state column row
  exact source_inverseSbox_algebra (state column row)

theorem source_shiftRows_refines_fips (state : State) : Aes256Blocks.shiftRowsForward state = Spec.Aes256.Block.shiftRows state := by
  apply Spec.Aes256.Block.word_ext <;> apply Spec.Aes256.Block.word_ext <;> rfl

theorem source_inverseShiftRows_refines_fips (state : State) :
    Aes256Blocks.shiftRowsBackward state = Spec.Aes256.Block.inverseShiftRows state := by
  apply Spec.Aes256.Block.word_ext <;> apply Spec.Aes256.Block.word_ext <;> rfl

theorem source_mixColumn_refines_fips (input : Word) : Aes256Blocks.mixColumn input = Spec.Aes256.Block.mixColumn input := by
  unfold Aes256Blocks.mixColumn
  rw [Abc.Refine.Aes256.source_mix_column_refines_fips]
  let a := input 0
  let b := input 1
  let c := input 2
  let d := input 3
  let times2 := Spec.Aes256.Block.fieldDouble
  let times3 (x : Byte) := times2 x ^^^ x
  change Spec.Aes256.Block.word (times2 a ^^^ times3 b ^^^ c ^^^ d) (a ^^^ times2 b ^^^ times3 c ^^^ d)
    (a ^^^ b ^^^ times2 c ^^^ times3 d) (times3 a ^^^ b ^^^ c ^^^ times2 d) = Spec.Aes256.Block.mixColumn input
  simp only [Spec.Aes256.Block.mixColumn, Spec.Aes256.Block.mulX_eq_fieldDouble]
  <;> rfl

theorem source_inverseMixColumn_refines_fips (input : Word) :
    Aes256Blocks.inverseMixColumn input = Spec.Aes256.Block.inverseMixColumn input := by
  unfold Aes256Blocks.inverseMixColumn
  rw [source_mixColumn_refines_fips]
  exact Spec.Aes256.Block.inverseMixColumnWithParity_refines input

private theorem source_mixColumns : Aes256Blocks.mixColumns = Spec.Aes256.Block.mixColumns := by
  funext state column
  exact source_mixColumn_refines_fips (state column)

private theorem source_inverseMixColumns : Aes256Blocks.inverseMixColumns = Spec.Aes256.Block.inverseMixColumns := by
  funext state column
  exact source_inverseMixColumn_refines_fips (state column)

private theorem source_addRoundKey : Aes256Blocks.addRoundKey = Spec.Aes256.Block.addRoundKey := rfl

private theorem source_expand_refines (count : Nat) (words : List Word) (rcon : Byte) :
    Aes256Blocks.expand Spec.Aes256.mulX Spec.Aes256.sbox count words rcon = Spec.Aes256.Block.expandWithRcon count words rcon := by
  induction count generalizing words rcon with
  | zero => rfl
  | succ count ih =>
    unfold Aes256Blocks.expand Spec.Aes256.Block.expandWithRcon
    exact ih _ _

theorem source_schedule_refines_fips (key : Key) : Aes256Blocks.schedule key = Spec.Aes256.Block.schedule key := by
  have scale : Extracted.Aes256.mulX = Spec.Aes256.mulX := funext source_mulX
  have substitute : Aes256Blocks.sbox = Spec.Aes256.sbox := funext source_sbox_algebra
  unfold Aes256Blocks.schedule Aes256Blocks.scheduleUsing
  rw [scale, substitute, source_expand_refines]
  exact Spec.Aes256.Block.scheduleWithRcon_refines key

set_option maxRecDepth 4096 in
theorem source_encrypt_rounds_refine (keys : Schedule) (state : State) :
    Aes256Blocks.encrypt keys state = Spec.Aes256.Block.encrypt keys state := by
  have shift : Aes256Blocks.shiftRowsForward = Spec.Aes256.Block.shiftRows := funext source_shiftRows_refines_fips
  rw [Aes256Blocks.encrypt, source_subBytes, shift, source_mixColumns, source_addRoundKey]
  rfl

set_option maxRecDepth 4096 in
theorem source_decrypt_rounds_refine (keys : Schedule) (state : State) :
    Aes256Blocks.decrypt keys state = Spec.Aes256.Block.decrypt keys state := by
  have shift : Aes256Blocks.shiftRowsBackward = Spec.Aes256.Block.inverseShiftRows := funext source_inverseShiftRows_refines_fips
  rw [Aes256Blocks.decrypt, source_inverseSubBytes, shift, source_inverseMixColumns, source_addRoundKey]
  rfl

theorem source_encrypt_refines_fips (key : Key) (state : State) :
    Aes256Blocks.encrypt (Aes256Blocks.schedule key) state = Spec.Aes256.Block.encryptBlock key state := by
  rw [source_encrypt_rounds_refine, source_schedule_refines_fips]
  rfl

theorem source_decrypt_refines_fips (key : Key) (state : State) :
    Aes256Blocks.decrypt (Aes256Blocks.schedule key) state = Spec.Aes256.Block.decryptBlock key state := by
  rw [source_decrypt_rounds_refine, source_schedule_refines_fips]
  rfl

theorem source_decrypt_encrypt (key : Key) (state : State) :
    Aes256Blocks.decrypt (Aes256Blocks.schedule key) (Aes256Blocks.encrypt (Aes256Blocks.schedule key) state) = state := by
  rw [source_encrypt_refines_fips, source_decrypt_refines_fips, Spec.Aes256.Block.decryptBlock_encryptBlock]

#print axioms source_sbox_refines_fips
#print axioms source_inverseSbox_refines_fips
#print axioms source_shiftRows_refines_fips
#print axioms source_inverseShiftRows_refines_fips
#print axioms source_mixColumn_refines_fips
#print axioms source_inverseMixColumn_refines_fips
#print axioms source_schedule_refines_fips
#print axioms source_encrypt_rounds_refine
#print axioms source_decrypt_rounds_refine
#print axioms source_encrypt_refines_fips
#print axioms source_decrypt_refines_fips
#print axioms source_decrypt_encrypt

end Abc.Refine.Aes256.Block

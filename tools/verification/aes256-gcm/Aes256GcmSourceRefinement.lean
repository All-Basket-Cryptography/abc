import Aes256BlockSourceRefinement
import GhashSourceRefinement

namespace Abc.Refine.Aes256Gcm.Portable

open Abc.Spec.Aes256Gcm.Composition
open Abc.Extracted

-- FIPS 197 maps octet 4 * column + row into the corresponding state cell.
def words (columns : Nat) (octets : Vector Byte (4 * columns)) : Fin columns → Fin 4 → Byte :=
  fun column row => octets[4 * column.val + row.val]'(by have := column.isLt; have := row.isLt; omega)

def octets (columns : Nat) (input : Fin columns → Fin 4 → Byte) : Vector Byte (4 * columns) :=
  Vector.ofFn fun i => input ⟨i.val / 4, by have := i.isLt; omega⟩ ⟨i.val % 4, by omega⟩

theorem octets_words (columns : Nat) (input : Vector Byte (4 * columns)) :
    octets columns (words columns input) = input := by
  apply Vector.ext
  intro i inside
  simp only [octets, words, Vector.getElem_ofFn]
  have index : 4 * (i / 4) + i % 4 = i := by omega
  simp [index]

theorem words_octets (columns : Nat) (input : Fin columns → Fin 4 → Byte) :
    words columns (octets columns input) = input := by
  funext column row
  simp only [words, octets, Vector.getElem_ofFn]
  have c := column.isLt
  have r := row.isLt
  have quotient : (4 * column.val + row.val) / 4 = column.val := by omega
  have remainder : (4 * column.val + row.val) % 4 = row.val := by omega
  have sameColumn : (⟨(4 * column.val + row.val) / 4, by omega⟩ : Fin columns) = column := Fin.ext quotient
  have sameRow : (⟨(4 * column.val + row.val) % 4, by omega⟩ : Fin 4) = row := Fin.ext remainder
  rw [sameColumn, sameRow]

def keyBytes (key : Key) : Vector Byte 32 :=
  ⟨(bigEndian 32 key.toNat).toArray, by simp⟩

def keyToAes (key : Key) : Abc.Spec.Aes256.Block.Key := words 8 (keyBytes key)
def blockToAes (block : Block) : Abc.Spec.Aes256.Block.State := words 4 (asTag block)
def blockFromAes (state : Abc.Spec.Aes256.Block.State) : Block := asBlock (octets 4 state).toList

theorem key_column_major (key : Key) :
    (octets 8 (keyToAes key)).toList = bigEndian 32 key.toNat := by
  rw [keyToAes, octets_words]
  rfl

theorem blockFromAes_blockToAes (block : Block) : blockFromAes (blockToAes block) = block := by
  rw [blockFromAes, blockToAes, octets_words, asBlock_asTag]

theorem blockToAes_blockFromAes (state : Abc.Spec.Aes256.Block.State) :
    blockToAes (blockFromAes state) = state := by
  rw [blockToAes, blockFromAes, asTag_asBlock, words_octets]

private def counterBytes (nonce : Nonce) (counter : BitVec 32) : Tag :=
  ⟨(bigEndian 12 nonce.toNat ++ bigEndian 4 counter.toNat).toArray, by simp⟩

private theorem counter_bytes_word (nonce : Nonce) (counter : BitVec 32) :
    asBlock (counterBytes nonce counter).toList = nonce ++ counter := by
  apply BitVec.eq_of_toNat_eq
  simp only [asBlock, counterBytes, Vector.toList_mk, decodeBigEndian_append,
    decodeBigEndian_bigEndian, bigEndian_length, BitVec.toNat_ofNat, BitVec.toNat_append]
  have n := nonce.isLt
  have c := counter.isLt
  change (nonce.toNat % 2^96 * 2^32 + counter.toNat % 2^32) % 2^128 =
    nonce.toNat <<< 32 ||| counter.toNat
  rw [Nat.mod_eq_of_lt n, Nat.mod_eq_of_lt c, ← Nat.shiftLeft_add_eq_or_of_lt c, Nat.shiftLeft_eq]
  exact Nat.mod_eq_of_lt (by omega)

theorem counter_column_major (nonce : Nonce) (counter : Nat) :
    (octets 4 (blockToAes (Ghash.counter_block nonce (BitVec.ofNat 32 counter)))).toList =
      bigEndian 12 nonce.toNat ++ bigEndian 4 (BitVec.ofNat 32 counter).toNat := by
  have encoded := counter_bytes_word nonce (BitVec.ofNat 32 counter)
  rw [blockToAes, octets_words, Abc.Refine.Ghash.source_counter_block_refines, counterBlock, ← encoded,
    asTag_asBlock]
  rfl

theorem hash_key_zero_block :
    (octets 4 (blockToAes 0)).toList = List.replicate 16 0 := by
  rw [blockToAes, octets_words]
  decide +kernel

def rustAes : AesApi :=
  { Context := Aes256Blocks.Schedule
    init := fun key => Aes256Blocks.schedule (keyToAes key)
    encryptBlock := fun context input => blockFromAes (Aes256Blocks.encrypt context (blockToAes input)) }

def fipsEncrypt : Encrypt := fun key input =>
  blockFromAes (Abc.Spec.Aes256.Block.encryptBlock (keyToAes key) (blockToAes input))

theorem rust_aes_refines_fips : rustAes.Refines fipsEncrypt := by
  unfold AesApi.Refines
  simp only [rustAes, fipsEncrypt]
  intro key input
  rw [Abc.Refine.Aes256.Block.source_encrypt_refines_fips]

def sealInPlace (key : Key) (nonce : Nonce) (aad plaintext : List Byte) : Option (Outcome Tag) :=
  Abc.Refine.Ghash.sourceSealWithModel (rustAes.encryptBlock (rustAes.init key)) nonce aad plaintext

def openInPlace (key : Key) (nonce : Nonce) (aad ciphertext : List Byte) (tag : Tag) :
    Option (Outcome Unit) :=
  Abc.Refine.Ghash.sourceOpenWithModel (rustAes.encryptBlock (rustAes.init key)) nonce aad ciphertext tag

theorem seal_in_place_refines (key : Key) (nonce : Nonce) (aad plaintext : List Byte)
    (aadFits : aad.length < 2^64) (plainFits : plaintext.length < 2^64) :
    sealInPlace key nonce aad plaintext = some (sealReference fipsEncrypt key nonce aad plaintext) := by
  rw [sealInPlace, show rustAes.encryptBlock (rustAes.init key) = fipsEncrypt key from
    funext (rust_aes_refines_fips key)]
  exact Abc.Refine.Ghash.source_seal_with_models_refines _ _ _ _ _ aadFits plainFits

theorem open_in_place_refines (key : Key) (nonce : Nonce) (aad ciphertext : List Byte) (tag : Tag)
    (aadFits : aad.length < 2^64) (cipherFits : ciphertext.length < 2^64) :
    openInPlace key nonce aad ciphertext tag = some (openReference fipsEncrypt key nonce aad ciphertext tag) := by
  rw [openInPlace, show rustAes.encryptBlock (rustAes.init key) = fipsEncrypt key from
    funext (rust_aes_refines_fips key)]
  exact Abc.Refine.Ghash.source_open_with_models_refines _ _ _ _ _ _ aadFits cipherFits

theorem open_in_place_rejects_tag (key : Key) (nonce : Nonce) (aad ciphertext : List Byte) (tag : Tag)
    (aadFits : aad.length ≤ aadLimit) (cipherFits : ciphertext.length ≤ payloadLimit)
    (wrong : tag ≠ authenticate (fipsEncrypt key) nonce aad ciphertext) :
    openInPlace key nonce aad ciphertext tag = some ⟨.error .authenticationFailed, ciphertext⟩ := by
  have a64 : aad.length < 2^64 := by unfold aadLimit at aadFits; omega
  have c64 : ciphertext.length < 2^64 := by unfold payloadLimit at cipherFits; omega
  rw [open_in_place_refines key nonce aad ciphertext tag a64 c64]
  simp [openReference, Nat.not_lt.mpr aadFits, Nat.not_lt.mpr cipherFits, Ne.symm wrong]

theorem seal_open_roundtrip (key : Key) (nonce : Nonce) (aad plaintext : List Byte)
    (aadFits : aad.length ≤ aadLimit) (plainFits : plaintext.length ≤ payloadLimit) :
    ∃ tag ciphertext, sealInPlace key nonce aad plaintext = some ⟨.ok tag, ciphertext⟩ ∧
      openInPlace key nonce aad ciphertext tag = some ⟨.ok (), plaintext⟩ := by
  have a64 : aad.length < 2^64 := by unfold aadLimit at aadFits; omega
  have p64 : plaintext.length < 2^64 := by unfold payloadLimit at plainFits; omega
  let ciphertext := gctr (fipsEncrypt key) nonce 2 plaintext
  let tag := authenticate (fipsEncrypt key) nonce aad ciphertext
  have cFits : ciphertext.length ≤ payloadLimit := by simpa [ciphertext] using plainFits
  have c64 : ciphertext.length < 2^64 := by unfold payloadLimit at cFits; omega
  refine ⟨tag, ciphertext, ?_, ?_⟩
  · simp only [seal_in_place_refines _ _ _ _ a64 p64, sealReference, Nat.not_lt.mpr plainFits,
      Nat.not_lt.mpr aadFits, if_false, ciphertext, tag]
  · rw [open_in_place_refines _ _ _ _ _ a64 c64]
    simp [openReference, Nat.not_lt.mpr plainFits, Nat.not_lt.mpr aadFits, tag, ciphertext, gctr_twice]

#print axioms octets_words
#print axioms words_octets
#print axioms key_column_major
#print axioms blockFromAes_blockToAes
#print axioms blockToAes_blockFromAes
#print axioms counter_column_major
#print axioms hash_key_zero_block
#print axioms rust_aes_refines_fips
#print axioms seal_in_place_refines
#print axioms open_in_place_refines
#print axioms open_in_place_rejects_tag
#print axioms seal_open_roundtrip

end Abc.Refine.Aes256Gcm.Portable

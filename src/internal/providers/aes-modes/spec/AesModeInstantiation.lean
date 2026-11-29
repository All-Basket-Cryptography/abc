import AesPrimitive
import AesStorageModes
import AesWrap

namespace Abc.Spec.AesModeInstantiation

open Abc.Spec

abbrev Variant := AesPrimitive.Variant
abbrev Key := AesPrimitive.Key
abbrev Block := AesPrimitive.Block
abbrev Bytes := AesStorageModes.Bytes

def encrypt (variant : Variant) (key : Key variant) : Block → Block :=
  AesPrimitive.encrypt variant (AesPrimitive.schedule variant key)

def decrypt (variant : Variant) (key : Key variant) : Block → Block :=
  AesPrimitive.decrypt variant (AesPrimitive.schedule variant key)

theorem decrypt_encrypt (variant : Variant) (key : Key variant) (block : Block) :
    decrypt variant key (encrypt variant key block) = block :=
  AesPrimitive.decrypt_encrypt variant (AesPrimitive.schedule variant key) block

theorem cbc_open_seal (variant : Variant) (key : Key variant) (iv : Block) (input : List Block) :
    AesStorageModes.cbcOpen (decrypt variant key) iv
      (AesStorageModes.cbcSeal (encrypt variant key) iv input) = input :=
  AesStorageModes.cbc_open_seal (encrypt variant key) (decrypt variant key)
    (decrypt_encrypt variant key) iv input

theorem ctr_roundtrip (variant : Variant) (key : Key variant) (initial : Block) (offset : Nat)
    (input : List Block) :
    AesStorageModes.ctrCrypt (encrypt variant key) initial offset
      (AesStorageModes.ctrCrypt (encrypt variant key) initial offset input) = input :=
  AesStorageModes.ctr_roundtrip (encrypt variant key) initial offset input

theorem ctr_keystream_injective (variant : Variant) (key : Key variant) (initial : Block)
    (count first second : Nat) (firstInRange : first < count) (secondInRange : second < count)
    (fits : AesStorageModes.ctrFits initial count)
    (same : encrypt variant key (AesStorageModes.ctrCounter initial first) =
      encrypt variant key (AesStorageModes.ctrCounter initial second)) : first = second := by
  apply AesStorageModes.ctr_counter_injective initial count first second firstInRange secondInRange fits
  simpa only [decrypt_encrypt] using congrArg (decrypt variant key) same

-- XTS uses two keys of the same supported width. The Boolean selects the
-- full 128-bit or 256-bit AES primitive for both the data and tweak keys.
def xtsVariant (wide : Bool) : Variant := if wide then .aes256 else .aes128

theorem xts_full_blocks_roundtrip (wide : Bool) (dataKey tweakKey : Key (xtsVariant wide))
    (dataUnit : Block) (input : List Block) :
    let variant := xtsVariant wide
    let tweak := encrypt variant tweakKey dataUnit
    AesStorageModes.xtsBlocks (decrypt variant dataKey) tweak
      (AesStorageModes.xtsBlocks (encrypt variant dataKey) tweak input) = input :=
  AesStorageModes.xts_blocks_roundtrip (encrypt (xtsVariant wide) dataKey)
    (decrypt (xtsVariant wide) dataKey) (decrypt_encrypt (xtsVariant wide) dataKey)
    (encrypt (xtsVariant wide) tweakKey dataUnit) input

private def byteColumn (index : Fin 16) : Fin 4 := ⟨index.val / 4, by have := index.isLt; omega⟩
private def byteRow (index : Fin 16) : Fin 4 := ⟨index.val % 4, by omega⟩

def blockBytes (block : Block) : Bytes :=
  List.ofFn fun index => AesPrimitive.unpack block (byteColumn index) (byteRow index)

def parseBlock (bytes : Bytes) : Block :=
  AesPrimitive.pack (fun column row => bytes[4 * column.val + row.val]?.getD 0)

theorem blockBytes_length (block : Block) : (blockBytes block).length = 16 := List.length_ofFn

theorem parseBlock_blockBytes (block : Block) : parseBlock (blockBytes block) = block := by
  calc
    parseBlock (blockBytes block) = AesPrimitive.pack (AesPrimitive.unpack block) := by
      apply congrArg AesPrimitive.pack
      funext column row
      have inRange : 4 * column.val + row.val < 16 := by
        have := column.isLt
        have := row.isLt
        omega
      simp only [blockBytes, List.getElem?_ofFn, dif_pos inRange, Option.getD_some]
      congr 2 <;> apply Fin.ext <;> simp [byteColumn, byteRow] <;> omega
    _ = block := AesPrimitive.pack_unpack block

theorem blockBytes_parseBlock (bytes : Bytes) (width : bytes.length = 16) :
    blockBytes (parseBlock bytes) = bytes := by
  apply List.ext_getElem?
  intro index
  by_cases inRange : index < 16
  · simp only [blockBytes, List.getElem?_ofFn, dif_pos inRange, parseBlock, AesPrimitive.unpack_pack]
    change some (bytes[4 * (index / 4) + index % 4]?.getD 0) = bytes[index]?
    have recombine : 4 * (index / 4) + index % 4 = index := by omega
    rw [recombine, List.getElem?_eq_getElem (by omega : index < bytes.length)]
    rfl
  · rw [List.getElem?_eq_none (by omega : bytes.length ≤ index)]
    simp [blockBytes, inRange]

def xtsBytes (cipher : Block → Block) (tweak : Block) (input : Bytes) : Bytes :=
  blockBytes (AesStorageModes.xex cipher tweak (parseBlock input))

private theorem xts_bytes_inverse (variant : Variant) (key : Key variant) (tweak : Block)
    (input : Bytes) (width : input.length = 16) :
    xtsBytes (decrypt variant key) tweak (xtsBytes (encrypt variant key) tweak input) = input := by
  simp only [xtsBytes, parseBlock_blockBytes, AesStorageModes.xex_inverse (encrypt variant key)
    (decrypt variant key) (decrypt_encrypt variant key), blockBytes_parseBlock input width]

theorem xts_ciphertext_stealing_roundtrip (wide : Bool) (dataKey : Key (xtsVariant wide))
    (tweak : Block) (full tail : Bytes) (fullWidth : full.length = 16) (tailFits : tail.length < 16) :
    let variant := xtsVariant wide
    let next := AesStorageModes.xtsAdvance tweak
    let wire := AesStorageModes.xtsSteal (xtsBytes (encrypt variant dataKey) tweak)
      (xtsBytes (encrypt variant dataKey) next) full tail
    AesStorageModes.xtsRestore (xtsBytes (decrypt variant dataKey) tweak)
      (xtsBytes (decrypt variant dataKey) next) wire.1 wire.2 = (full, tail) := by
  apply AesStorageModes.xts_steal_roundtrip
  · intro input _
    exact blockBytes_length _
  · exact xts_bytes_inverse _ dataKey tweak
  · exact xts_bytes_inverse _ dataKey (AesStorageModes.xtsAdvance tweak)
  · exact fullWidth
  · exact tailFits

def packPair (pair : AesModes.Wrap.Pair) : Block := pair.1 ++ pair.2
def unpackPair (block : Block) : AesModes.Wrap.Pair := (block.extractLsb' 64 64, block.extractLsb' 0 64)

theorem packPair_unpackPair (block : Block) : packPair (unpackPair block) = block :=
  BitVec.extractLsb'_append_extractLsb'

theorem unpackPair_packPair (pair : AesModes.Wrap.Pair) : unpackPair (packPair pair) = pair := by
  obtain ⟨left, right⟩ := pair
  change ((left ++ right).extractLsb' 64 64, (left ++ right).extractLsb' 0 64) = (left, right)
  rw [BitVec.extractLsb'_append_eq_left, BitVec.extractLsb'_append_eq_right]

def encryptPair (variant : Variant) (key : Key variant) (pair : AesModes.Wrap.Pair) : AesModes.Wrap.Pair :=
  unpackPair (encrypt variant key (packPair pair))

def decryptPair (variant : Variant) (key : Key variant) (pair : AesModes.Wrap.Pair) : AesModes.Wrap.Pair :=
  unpackPair (decrypt variant key (packPair pair))

theorem decryptPair_encryptPair (variant : Variant) (key : Key variant) (pair : AesModes.Wrap.Pair) :
    decryptPair variant key (encryptPair variant key pair) = pair := by
  simp only [encryptPair, decryptPair, packPair_unpackPair, decrypt_encrypt, unpackPair_packPair]

theorem kw_six_rounds_roundtrip (variant : Variant) (key : Key variant) (state : AesModes.Wrap.State) :
    AesModes.Wrap.unwrapRounds (decryptPair variant key) state.2.length 6
      (AesModes.Wrap.wrapRounds (encryptPair variant key) state.2.length 6 state) = state :=
  AesModes.Wrap.unwrap_rounds_wrap (encryptPair variant key) (decryptPair variant key)
    (decryptPair_encryptPair variant key) state.2.length 6 state

#print axioms decrypt_encrypt
#print axioms cbc_open_seal
#print axioms ctr_roundtrip
#print axioms ctr_keystream_injective
#print axioms xts_full_blocks_roundtrip
#print axioms parseBlock_blockBytes
#print axioms blockBytes_parseBlock
#print axioms xts_ciphertext_stealing_roundtrip
#print axioms packPair_unpackPair
#print axioms unpackPair_packPair
#print axioms decryptPair_encryptPair
#print axioms kw_six_rounds_roundtrip

end Abc.Spec.AesModeInstantiation

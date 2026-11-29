import KeyDerivation
import Sha256Spec
import Sha512Spec

namespace Abc.Spec.KeyDerivation.Reference

open Abc.Spec.SpongeProfiles (Bytes splitBlocks)

-- FIPS 180-4 §5.3.4.
def sha384Initial : Sha512.State :=
  ⟨0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4⟩

def sha256Digest (message : Bytes) : Bytes :=
  let padded := message ++ Sha256.padding message
  let state := (splitBlocks 64 padded).foldl Sha256.compress Sha256.initial
  Sha256.encode state

def sha512Digest (initial : Sha512.State) (message : Bytes) : Bytes :=
  let padded := message ++ Sha512.padding message.length
  let state := (splitBlocks 128 padded).foldl Sha512.compress initial
  Sha512.encode state

def hashDigest (digest : Digest) (message : Bytes) : Bytes :=
  match digest with
  | .sha256 => sha256Digest message
  | .sha384 => (sha512Digest sha384Initial message).take 48
  | .sha512 => sha512Digest Sha512.initial message
  | .sha3_256 => SpongeProfiles.keccak .s256 false 0x06 message 32

def hashMac (digest : Digest) (key message : Bytes) : Bytes :=
  let block := blockWidth digest
  let shortKey := if block < key.length then hashDigest digest key else key
  let padded := shortKey ++ List.replicate (block - shortKey.length) 0
  let ipad := padded.map (fun byte => byte ^^^ 0x36)
  let opad := padded.map (fun byte => byte ^^^ 0x5c)
  hashDigest digest (opad ++ hashDigest digest (ipad ++ message))

def primitives : Primitives where
  hash := hashDigest
  hmac := hashMac
  kmac := fun strength key context label length => SpongeProfiles.kmac strength false key context label length

theorem sha256_state_output_width (state : Sha256.State) : (Sha256.encode state).length = 32 := by
  change ([state.a, state.b, state.c, state.d, state.e, state.f, state.g, state.h].flatMap
    (fun word => Abc.Foundation.bytesBigEndian 4 word.toNat)).length = 32
  simp [Abc.Foundation.bytesBigEndian]

theorem sha512_state_output_width (state : Sha512.State) : (Sha512.encode state).length = 64 := by
  simp [Sha512.encode, Abc.Foundation.bytesBigEndian]

theorem hash_width (digest : Digest) (message : Bytes) : (hashDigest digest message).length = width digest := by
  cases digest with
  | sha256 => exact sha256_state_output_width _
  | sha384 => simp [hashDigest, sha512Digest, sha512_state_output_width, width]
  | sha512 => exact sha512_state_output_width _
  | sha3_256 => exact SpongeProfiles.keccak_length _ _ _ _ _

theorem primitive_widths : OutputWidths primitives := by
  constructor
  · exact hash_width
  · intro digest key message
    unfold primitives hashMac
    exact hash_width _ _
  · intro strength key context label length
    exact SpongeProfiles.kmac_length strength false key context label length

theorem reference_derive_length (profile : Profile) (secret info salt label output : Bytes) (length : Nat)
    (success : derive primitives profile secret info salt label length = some output) :
    output.length = length :=
  derive_length primitives primitive_widths profile secret info salt label length output success

#print axioms reference_derive_length

end Abc.Spec.KeyDerivation.Reference

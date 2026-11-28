"""Emit the PBKDF2 Lean model only after replaying its pinned LLBC paths."""

from .llbc import PbkdfCrate, check_block, check_derive, validation_limits


MODEL = """import Pbkdf2HmacContract

namespace Abc.Extracted.Pbkdf2

open Abc.Spec.Sha256 (Message)
open Abc.Spec.Pbkdf2 (Error)

def validate (password salt output : Nat) : Option Error :=
  if password > {password_limit} then some .passwordTooLong
  else if salt > {salt_limit} then some .saltTooLong
  else if output = 0 then some .outputLength
  else if output > {output_limit} then some .outputLength
  else none

def indexBytes (index : Nat) : Message := Abc.Foundation.bytesBigEndian 4 index

def xor (left right : Message) : Message := List.zipWith (· ^^^ ·) left right

def mapError : Abc.Spec.HmacSha256.Error → Error
  | .keyTooLong => .passwordTooLong
  | .messageTooLong => .saltTooLong

def finishAfter (ops : HmacOps α) : α → List Message → Except Abc.Spec.HmacSha256.Error Message
  | active, [] => ops.finish active
  | active, chunk :: tail => do
    let next ← ops.update active chunk
    finishAfter ops next tail

def prf (ops : HmacOps α) (prepared : α) (chunks : List Message) : Except Error Message :=
  (finishAfter ops (ops.fork prepared) chunks).mapError mapError

def rounds (ops : HmacOps α) (prepared : α) : Nat → Message → Message → Except Error Message
  | 0, _, accumulator => .ok accumulator
  | more + 1, previous, accumulator => do
    let next ← prf ops prepared [previous]
    rounds ops prepared more next (xor accumulator next)

def deriveBlock (ops : HmacOps α) (prepared : α) (salt : Message) (additionalRounds index : Nat) : Except Error Message := do
  let first ← prf ops prepared [salt, indexBytes index]
  rounds ops prepared additionalRounds first first

def writeBlocks (makeBlock : Nat → Except Error Message) : Nat → Nat → Message → Except Error Unit × Message
  | 0, _, output => (.ok (), output)
  | count + 1, index, output =>
    match makeBlock index with
    | .error reason => (.error reason, output)
    | .ok block =>
      let width := min 32 output.length
      let result := writeBlocks makeBlock count (index + 1) (output.drop width)
      (result.1, block.take width ++ result.2)

def derive (ops : HmacOps α) (password salt : Message) (additionalRounds : Nat) (output : Message) :
    Except Error Unit × Message :=
  match validate password.length salt.length output.length with
  | some reason => (.error reason, output)
  | none =>
    match ops.new password with
    | .error reason => (.error (mapError reason), output)
    | .ok prepared => writeBlocks
        (fun index => deriveBlock ops prepared salt additionalRounds ((BitVec.ofNat 32 (index - 1) + 1).toNat))
        ((output.length + 31) / 32) 1 output

end Abc.Extracted.Pbkdf2
"""


def translate(artifact, target):
    crate = PbkdfCrate(artifact, target)
    password, salt, output = validation_limits(crate)
    check_derive(crate)
    check_block(crate)
    return MODEL.format(password_limit=password, salt_limit=salt, output_limit=output)

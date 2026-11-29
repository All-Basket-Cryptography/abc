import EcdsaWire
import ReferenceInputs

set_option exponentiation.threshold 1024
set_option maxRecDepth 4096

namespace Abc.SignatureVerification.EcdsaReference
open EcdsaWire ReferenceInputs

/-! Executable FIPS 186-5 §6.4.2 reference with SEC 1 §2.2.1 affine group operations.
This arithmetic reference exercises public values and is for fixture replay. -/

def orderBits : Curve → Nat
  | .p256 | .secp256k1 => 256
  | .p384 => 384
  | .p521 => 521

theorem order_bit_length (curve : Curve) : curve.order.log2 + 1 = orderBits curve := by
  cases curve <;> decide

def basePoint : Curve → Nat × Nat
  | .p256 => (
      0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
  | .p384 => (
      0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
      0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f)
  | .p521 => (
      0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
      0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650)
  | .secp256k1 => (
      0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,
      0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8)

theorem generator_on_curve (curve : Curve) : OnCurve curve (basePoint curve) := by
  cases curve <;> decide

private def inverseLoop : Nat → Int → Int → Int → Int → Option Int
  | 0, _, _, _, _ => none
  | fuel + 1, oldRemainder, remainder, oldCoeff, coeff =>
    if remainder = 0 then
      if oldRemainder = 1 then some oldCoeff else none
    else
      let quotient := oldRemainder / remainder
      inverseLoop fuel remainder (oldRemainder % remainder) coeff (oldCoeff - quotient * coeff)

-- Two Euclidean iterations reduce a nonzero remainder by at least one bit.
def inverse (modulus : Nat) (value : Int) : Option Int :=
  let reduced := value % modulus
  match inverseLoop (2 * modulus.log2 + 3) modulus reduced 0 1 with
  | none => none
  | some candidate =>
    let result := candidate % modulus
    if reduced * result % modulus = 1 then some result else none

theorem inverse_is_inverse (modulus : Nat) (value result : Int)
    (success : inverse modulus value = some result) :
    (value % modulus) * result % modulus = 1 := by
  unfold inverse at success
  dsimp only at success
  split at success
  · contradiction
  · split at success
    · cases success
      assumption
    · contradiction

inductive Point where
  | infinity
  | affine (x y : Int)
  deriving DecidableEq

def Point.ofCoordinates (point : Nat × Nat) : Point := .affine point.1 point.2

def add (curve : Curve) : Point → Point → Option Point
  | .infinity, right => some right
  | left, .infinity => some left
  | .affine x₁ y₁, .affine x₂ y₂ =>
    let p := curve.prime
    if x₁ = x₂ && (y₁ + y₂) % p = 0 then some .infinity
    else do
      let (numerator, denominator) :=
        if x₁ = x₂ then (3 * x₁ * x₁ + (curve.a : Int), 2 * y₁)
        else (y₂ - y₁, x₂ - x₁)
      let denominatorInv ← inverse p denominator
      let slope := (numerator * denominatorInv) % p
      let x₃ := (slope * slope - x₁ - x₂) % p
      let y₃ := (slope * (x₁ - x₃) - y₁) % p
      pure (.affine x₃ y₃)

theorem add_opposite (curve : Curve) (x y : Int) :
    add curve (.affine x y) (.affine x (-y)) = some .infinity := by
  have cancel : y + -y = 0 := by omega
  simp [add, cancel]

private def scaleLoop (curve : Curve) : Nat → Nat → Point → Option Point
  | 0, _, _ => none
  | fuel + 1, scalar, point =>
    if scalar = 0 then some .infinity
    else do
      let half ← scaleLoop curve fuel (scalar / 2) point
      let doubled ← add curve half half
      if scalar % 2 = 0 then pure doubled
      else add curve point doubled

def scale (curve : Curve) (scalar : Nat) (point : Point) : Option Point :=
  scaleLoop curve (scalar.log2 + 2) scalar point

private def octets (wire : List UInt8) : List Octet :=
  wire.map (fun byte => ⟨byte.toNat, byte.toNat_lt⟩)

-- Use the leftmost min(hashBits, orderBits) bits of the unsigned hash.
def digestRepresentative (curve : Curve) (digest : List UInt8) : Nat :=
  readBE (octets digest) / 2 ^ (8 * digest.length - orderBits curve)

theorem short_digest_retained (curve : Curve) (digest : List UInt8)
    (width : 8 * digest.length ≤ orderBits curve) :
    digestRepresentative curve digest = readBE (octets digest) := by
  simp [digestRepresentative, Nat.sub_eq_zero_of_le width]

def verifyEquation (curve : Curve) (point scalars : Nat × Nat) (representative : Nat) : Bool :=
  let check := do
    let sInv ← inverse curve.order scalars.2
    let u := ((representative * sInv) % (curve.order : Int)).toNat
    let v := ((scalars.1 * sInv) % (curve.order : Int)).toNat
    let first ← scale curve u (.ofCoordinates (basePoint curve))
    let second ← scale curve v (.ofCoordinates point)
    add curve first second
  match check with
  | some (.affine x _) => x.toNat % curve.order == scalars.1
  | _ => false

def verify (curve : Curve) (digest : List UInt8 → List UInt8)
    (key message signature : List UInt8) : Bool :=
  match decodePoint curve (octets key), decodeSignature curve (octets signature) with
  | some point, some scalars =>
    verifyEquation curve point scalars (digestRepresentative curve (digest message))
  | _, _ => false

theorem verification_requires_canonical_inputs (curve : Curve) (digest : List UInt8 → List UInt8)
    (key message signature : List UInt8) (accepted : verify curve digest key message signature = true) :
    ∃ point scalars,
      octets key = encodePoint curve point ∧ OnCurve curve point ∧
      octets signature = encodePair curve.width scalars ∧ ScalarsInRange curve scalars := by
  cases hkey : decodePoint curve (octets key) with
  | none => simp [verify, hkey] at accepted
  | some point =>
    cases hsig : decodeSignature curve (octets signature) with
    | none => simp [verify, hkey, hsig] at accepted
    | some scalars =>
      obtain ⟨keyEncoded, onCurve⟩ := decodePoint_iff.mp hkey
      obtain ⟨sigEncoded, inRange⟩ := decodeSignature_iff.mp hsig
      exact ⟨point, scalars, keyEncoded, onCurve, sigEncoded, inRange⟩

private def verifyVector (vector : Vector) : Bool :=
  let run curve digest := verify curve digest vector.key vector.message vector.signature
  match vector.id with
  | 15 => run .p384 sha256
  | 16 => run .p384 sha384
  | 17 => run .p384 sha512
  | 18 => run .p521 sha512
  | 19 => run .secp256k1 sha256
  | 20 => run .p256 sha384
  | _ => false

def verifyVectors (path : System.FilePath) : IO Unit :=
  replay path "ECDSA" (List.range' 15 6) verifyVector

#print axioms order_bit_length
#print axioms generator_on_curve
#print axioms inverse_is_inverse
#print axioms add_opposite
#print axioms short_digest_retained
#print axioms verification_requires_canonical_inputs

end Abc.SignatureVerification.EcdsaReference

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "usage: lean --run EcdsaReferenceVectors.lean <vectors>")
  Abc.SignatureVerification.EcdsaReference.verifyVectors path

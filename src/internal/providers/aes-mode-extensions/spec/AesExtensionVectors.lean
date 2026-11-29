import AesGmac

open Abc.Spec.AesModeExtensions
open Abc.Spec.AesPrimitive (Variant Key)
open Abc.Spec.AesModeInstantiation (blockBytes parseBlock)
open Abc.Spec.Aes256Gcm

private def hexDigit (c : Char) : Option Nat :=
  if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else if 'A' ≤ c && c ≤ 'F' then some (c.toNat - 'A'.toNat + 10)
  else none

private def fromHexChars : List Char → Option Bytes
  | [] => some []
  | high :: low :: rest => do
    let high ← hexDigit high
    let low ← hexDigit low
    let remaining ← fromHexChars rest
    pure (BitVec.ofNat 8 (16 * high + low) :: remaining)
  | [_] => none

private def fromHex (input : String) : Option Bytes := fromHexChars input.toList

private def chunks16 : Nat → Bytes → List Bytes
  | 0, _ => []
  | count + 1, bytes => bytes.take 16 :: chunks16 count (bytes.drop 16)

private def encodeBlocks (blocks : List Block) : Bytes := blocks.flatMap blockBytes

private def decodeBlocks (length : Nat) (bytes : Bytes) : List Block :=
  (chunks16 (length / 16) bytes).map parseBlock

private def runCts (sealing : Bool) (mode : CtsOrder) (enc dec : Block → Block)
    (iv : Block) (input : Bytes) : Option Bytes :=
  if input.length < 16 then none
  else if input.length = 16 then
    let block := parseBlock input
    some (blockBytes (if sealing then ctsSealSingle enc iv block else ctsOpenSingle dec iv block))
  else
    let tailLength := ctsTailLength input.length
    let prefixLength := input.length - 16 - tailLength
    let preceding := decodeBlocks prefixLength input
    let tail := input.drop prefixLength
    if sealing then
      let packet := ctsSealPacket mode enc iv preceding (parseBlock (tail.take 16)) (tail.drop 16)
      some (encodeBlocks packet.1 ++ packet.2)
    else
      let opened := ctsOpenPacket mode dec iv tailLength preceding tail
      some (encodeBlocks opened.1 ++ blockBytes opened.2.1 ++ opened.2.2)

private def variantOf (id : Nat) : Variant :=
  match (id - 1) % 3 with
  | 0 => .aes128
  | 1 => .aes192
  | _ => .aes256

private def orderOf (id : Nat) : CtsOrder :=
  if id < 13 then .cs1 else if id < 16 then .cs2 else .cs3

-- The executable reference focuses on short known answers, boundary
-- cases, and the six RFC 3962 CS3 examples, including aligned swaps.
private def selected (id size : Nat) (rejects : Bool) : Bool :=
  if size > 160 then false
  else if rejects then true
  else if id ≤ 3 then size == 1
  else if id ≤ 9 then size == 16
  else if id ≤ 18 then size == 17 || (id == 16 && [31, 32, 47, 48, 64].contains size)
  else size == 0 || size == 16

private def cipher (sealing : Bool) (id : Nat) (enc dec : Block → Block) (iv : Block)
    (input : Bytes) : Option Bytes :=
  if id ≤ 3 then
    some (if sealing then cfb8Seal enc iv input else cfb8Open enc iv input)
  else if id ≤ 6 then
    if input.length % 16 ≠ 0 then none else
    let blocks := decodeBlocks input.length input
    some (encodeBlocks (if sealing then cfb128Seal enc iv blocks else cfb128Open enc iv blocks))
  else if id ≤ 9 then
    some ((ofbCrypt enc iv (chunks16 ((input.length + 15) / 16) input)).flatten)
  else
    runCts sealing (orderOf id) enc dec iv input

private def checkVector (row : Nat) (id : Nat) (key iv input : Bytes)
    (expected : Option Bytes) : IO Unit := do
  let check (ok : Bool) (label : String) : IO Unit :=
    unless ok do throw (IO.userError s!"line {row}, profile {id}: {label}")
  let variant := variantOf id
  check (1 ≤ id && id ≤ 21) "unknown profile ID"
  let acceptedLength := key.length == 4 * variant.words &&
    iv.length == (if id ≥ 19 then 12 else 16)
  if !acceptedLength then
    check expected.isNone "positive vector has an invalid key or IV width"
    return
  let expandedKey : Key variant :=
    fun word byte => key[4 * word.val + byte.val]?.getD 0
  let enc := evalEncrypt variant expandedKey
  let dec := evalDecrypt variant expandedKey
  if id ≥ 19 then
    let nonce : Nonce := BitVec.ofNat 96 (Composition.decodeBigEndian iv)
    check ((gmac enc nonce input).map (·.toList) == expected) "GMAC result mismatch"
    if expected.isNone then return
    let some tag := gmac enc nonce input
      | throw (IO.userError s!"line {row}, profile {id}: GMAC rejected the input")
    check (gmacVerify enc nonce input tag) "GMAC rejected its expected tag"
    let wrong := Composition.asTag (Composition.asBlock tag.toList ^^^ 1)
    check (!gmacVerify enc nonce input wrong) "GMAC accepted a changed tag"
  else
    let iv := parseBlock iv
    check (cipher true id enc dec iv input == expected) "encryption mismatch"
    match expected with
    | some wire => check (cipher false id enc dec iv wire == some input) "decryption mismatch"
    | none => check (cipher false id enc dec iv input).isNone "decryption accepted the input"

def main (arguments : List String) : IO Unit := do
  let [path] := arguments
    | throw (IO.userError "expected an AES-extension vectors file")
  let lines ← IO.FS.lines path
  let mut checked := 0
  let mut positiveShapes : List (Nat × Nat) := []
  for row in [:lines.size] do
    let line := lines[row]!.trimAscii.toString
    unless line.startsWith "#" || line.isEmpty do
      let [id, key, iv, input, output] := line.splitOn "|"
        | throw (IO.userError s!"line {row + 1}: malformed vector record")
      let some id := id.toNat? | throw (IO.userError s!"line {row + 1}: malformed profile ID")
      let size := input.utf8ByteSize / 2
      let rejects := output == "-"
      -- Keep the reference replay bounded. Runtime SDKs cover the entire corpus.
      if selected id size rejects && (rejects || !(positiveShapes.contains (id, size))) then
        let some key := fromHex key | throw (IO.userError s!"line {row + 1}: malformed key")
        let some iv := fromHex iv | throw (IO.userError s!"line {row + 1}: malformed IV")
        let some input := fromHex input | throw (IO.userError s!"line {row + 1}: malformed input")
        let expected ← if output == "-" then pure none else
          match fromHex output with
          | some bytes => pure (some bytes)
          | none => throw (IO.userError s!"line {row + 1}: malformed output")
        checkVector (row + 1) id key iv input expected
        checked := checked + 1
        unless rejects do
          positiveShapes := (id, size) :: positiveShapes
  unless checked > 0 do throw (IO.userError "empty AES extension vector corpus")
  let profiles := (positiveShapes.map Prod.fst).eraseDups
  IO.println s!"Lean executed {checked} AES extension vectors for {profiles.length} profiles, including inverse operations, rejected inputs, and changed GMAC tags."

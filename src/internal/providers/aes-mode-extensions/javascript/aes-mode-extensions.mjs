import { createCipheriv, createDecipheriv, timingSafeEqual } from "node:crypto";
import { asUint8Array } from "../../../inputs/bytes.mjs";

const blockBytes = 16;
const nonceBytes = 12;
const maxInputBytes = 2 ** 31 - 1;
const modes = ["cfb8", "cfb", "ofb", "cs1", "cs2", "cs3", "gmac"];
const keyWidths = [16, 24, 32];

function prepare(id, key, context, input, authenticating) {
  if (!Number.isInteger(id) || id < 1 || id > 21 || (id > 18) !== authenticating) {
    throw new RangeError("Unknown AES mode");
  }
  const mode = modes[Math.floor((id - 1) / 3)];
  key = asUint8Array(key);
  context = asUint8Array(context);
  input = asUint8Array(input);
  if (key.length !== keyWidths[(id - 1) % 3]) throw new RangeError("Wrong AES key length");
  if (context.length !== (authenticating ? nonceBytes : blockBytes)) {
    throw new RangeError(authenticating ? "Expected a 12-byte GMAC nonce" : "Expected a 16-byte AES IV");
  }
  if (input.length > maxInputBytes) throw new RangeError("AES input exceeds the profile limit");
  if (mode === "cfb" && input.length % blockBytes !== 0) {
    throw new RangeError("CFB128 requires complete 16-byte segments");
  }
  if (mode.startsWith("cs") && input.length < blockBytes) {
    throw new RangeError("CBC ciphertext stealing requires at least one block");
  }
  return { mode, key, context, input };
}

function startCipher(mode, key, iv, opening) {
  const start = opening ? createDecipheriv : createCipheriv;
  const cipher = start(`aes-${8 * key.length}-${mode}`, key, iv);
  cipher.setAutoPadding(false);
  return cipher;
}

function joinBytes(parts) {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function transform(mode, key, iv, parts, opening, trailing) {
  const cipher = startCipher(mode, key, iv, opening);
  const result = [];
  try {
    for (const part of parts) result.push(cipher.update(part));
    result.push(cipher.final());
    return joinBytes(trailing ? [...result, trailing] : result);
  } finally {
    if (opening) {
      for (const part of result) part.fill(0);
    }
  }
}

function sealStolen(mode, key, iv, input, tailBytes, prefixLength) {
  const cipher = startCipher("cbc", key, iv, false);
  const paddedTail = new Uint8Array(blockBytes);
  paddedTail.set(input.subarray(input.length - tailBytes));
  try {
    const body = cipher.update(input.subarray(0, prefixLength + blockBytes));
    const last = cipher.update(paddedTail);
    cipher.final();

    const prefix = body.subarray(0, prefixLength);
    const stolen = body.subarray(prefixLength, prefixLength + tailBytes);
    return mode === "cs1" ? joinBytes([prefix, stolen, last]) : joinBytes([prefix, last, stolen]);
  } finally {
    paddedTail.fill(0);
  }
}

function openStolen(mode, key, iv, input, tailBytes, prefixLength) {
  const prefix = input.subarray(0, prefixLength);
  const stolenStart = mode === "cs1" ? prefixLength : prefixLength + blockBytes;
  const lastStart = mode === "cs1" ? prefixLength + tailBytes : prefixLength;
  const stolen = input.subarray(stolenStart, stolenStart + tailBytes);
  const last = input.subarray(lastStart, lastStart + blockBytes);
  if (tailBytes === blockBytes) return transform("cbc", key, iv, [prefix, stolen, last], true);

  // Decrypt the final block to recover the suffix of its CBC predecessor.
  const unmasked = transform("ecb", key, null, [last], true);
  const predecessor = unmasked.slice();
  predecessor.set(stolen);
  for (let index = 0; index < tailBytes; index++) unmasked[index] ^= stolen[index];

  try {
    return transform("cbc", key, iv, [prefix, predecessor], true, unmasked.subarray(0, tailBytes));
  } finally {
    predecessor.fill(0);
    unmasked.fill(0);
  }
}

function cipherBytes({ mode, key, context: iv, input }, opening) {
  if (!mode.startsWith("cs")) return transform(mode, key, iv, [input], opening);
  const remainder = input.length % blockBytes;
  if (input.length === blockBytes || (remainder === 0 && mode !== "cs3")) {
    return transform("cbc", key, iv, [input], opening);
  }

  const tailBytes = remainder || blockBytes;
  const prefixLength = input.length - blockBytes - tailBytes;
  return opening
    ? openStolen(mode, key, iv, input, tailBytes, prefixLength)
    : sealStolen(mode, key, iv, input, tailBytes, prefixLength);
}

function gmac({ key, context: nonce, input: aad }) {
  const cipher = createCipheriv(`aes-${8 * key.length}-gcm`, key, nonce, { authTagLength: blockBytes });
  cipher.setAAD(aad);
  cipher.final();
  return Uint8Array.from(cipher.getAuthTag());
}

export function seal(id, key, iv, input) {
  return cipherBytes(prepare(id, key, iv, input, false), false);
}

export function open(id, key, iv, input) {
  return cipherBytes(prepare(id, key, iv, input, false), true);
}

export function authenticate(id, key, nonce, aad) {
  return gmac(prepare(id, key, nonce, aad, true));
}

export function verify(id, key, nonce, aad, tag) {
  let operands;
  try {
    tag = asUint8Array(tag);
    if (tag.length !== blockBytes) return false;
    operands = prepare(id, key, nonce, aad, true);
  } catch (error) {
    if (error instanceof TypeError || error instanceof RangeError) return false;
    throw error;
  }
  return timingSafeEqual(gmac(operands), tag);
}

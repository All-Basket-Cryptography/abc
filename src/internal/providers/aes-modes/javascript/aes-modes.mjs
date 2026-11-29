import { createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';
import { asUint8Array } from '../../../inputs/bytes.mjs';

const blockSize = 16;
const maxInputBytes = 2 ** 31 - 1 - 32;
const maxXtsBytes = 16 * 2 ** 20;
const openOverhead = { siv: 16, kw: 8, kwp: 15 };
const kwIv = Uint8Array.of(0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6);
const kwpIv = Uint8Array.of(0xa6, 0x59, 0x59, 0xa6);

const profiles = [
  ['cbc', 16], ['cbc', 24], ['cbc', 32],
  ['ctr', 16], ['ctr', 24], ['ctr', 32],
  ['cmac', 16], ['cmac', 24], ['cmac', 32],
  ['siv', 16], ['siv', 24], ['siv', 32],
  ['kw', 16], ['kw', 24], ['kw', 32],
  ['kwp', 16], ['kwp', 24], ['kwp', 32],
  ['xts', 16], ['xts', 32],
];

function checkCounter(counter, length) {
  if (length <= blockSize) return;
  let initial = 0n;
  for (const byte of counter) initial = (initial << 8n) | BigInt(byte);
  const last = initial + BigInt(Math.ceil(length / blockSize) - 1);
  if (last >= (1n << 128n)) throw new RangeError('AES-CTR counter would wrap');
}

function validate(id, key, context, input, opening) {
  const profile = Number.isInteger(id) ? profiles[id - 1] : undefined;
  if (!profile) throw new RangeError('Unknown AES mode');
  const [mode, width] = profile;
  const keyLength = mode === 'siv' || mode === 'xts' ? 2 * width : width;
  if (key.length !== keyLength) throw new RangeError('Wrong AES key length');
  const overhead = opening ? (openOverhead[mode] ?? 0) : 0;
  if (context.length > maxInputBytes || input.length > maxInputBytes + overhead) {
    throw new RangeError('AES input exceeds profile limit');
  }
  if (mode === 'cbc' || mode === 'ctr' || mode === 'xts') {
    if (context.length !== blockSize) throw new RangeError('Expected a 16-byte IV, counter, or tweak');
  } else if (mode !== 'siv' && context.length !== 0) {
    throw new RangeError('Expected an empty context');
  }

  switch (mode) {
    case 'cbc':
      if (!input.length || input.length % blockSize) throw new RangeError('Expected complete CBC blocks');
      break;
    case 'ctr':
      checkCounter(context, input.length);
      break;
    case 'cmac':
      if (opening) throw new RangeError('CMAC has no opening operation');
      break;
    case 'siv':
      if (opening && input.length < blockSize) throw new RangeError('Truncated AES-SIV packet');
      break;
    case 'kw':
      if (input.length < (opening ? 24 : 16) || input.length % 8) throw new RangeError('Invalid AES-KW length');
      break;
    case 'kwp':
      if (opening ? input.length < 16 || input.length % 8 : input.length < 1) {
        throw new RangeError('Invalid AES-KWP length');
      }
      break;
    case 'xts':
      if (input.length < blockSize || input.length > maxXtsBytes) throw new RangeError('Invalid XTS data unit length');
      if (timingSafeEqual(key.subarray(0, width), key.subarray(width))) {
        throw new RangeError('AES-XTS requires two distinct keys');
      }
      break;
  }
  return profile;
}

function cipherBytes(name, key, iv, input, opening) {
  const create = opening ? createDecipheriv : createCipheriv;
  const cipher = create(name, key, iv);
  if (name.endsWith('-cbc')) cipher.setAutoPadding(false);
  let head;
  let tail;
  try {
    head = cipher.update(input);
    tail = cipher.final();
    // Use a fresh, exact-length view independent of Node's Buffer pool.
    const output = new Uint8Array(head.length + tail.length);
    output.set(head);
    output.set(tail, head.length);
    return output;
  } finally {
    if (opening) {
      head?.fill(0);
      tail?.fill(0);
    }
  }
}

function double(block) {
  const output = new Uint8Array(blockSize);
  for (let index = 0; index < blockSize - 1; index++) {
    output[index] = (block[index] << 1) | (block[index + 1] >>> 7);
  }
  output[blockSize - 1] = (block[blockSize - 1] << 1) ^ (0x87 & -(block[0] >>> 7));
  return output;
}

function xorInto(left, right) {
  for (let index = 0; index < blockSize; index++) left[index] ^= right[index];
}

function cmac(key, input, xorTail) {
  const cipher = createCipheriv(`aes-${8 * key.length}-ecb`, key, null);
  cipher.setAutoPadding(false);
  // Encrypting zero derives K1. This ECB call has no chaining state.
  const k1 = double(cipher.update(new Uint8Array(blockSize)));
  const complete = input.length > 0 && input.length % blockSize === 0;
  const finalKey = complete ? k1 : double(k1);
  const count = Math.max(1, Math.ceil(input.length / blockSize));
  const tailOffset = input.length - blockSize;
  let state = new Uint8Array(blockSize);
  for (let block = 0; block < count; block++) {
    const offset = block * blockSize;
    const used = Math.min(blockSize, input.length - offset);
    for (let index = 0; index < used; index++) {
      const position = offset + index;
      state[index] ^= input[position];
      if (xorTail && position >= tailOffset) state[index] ^= xorTail[position - tailOffset];
    }
    if (block === count - 1) {
      if (!complete) state[used] ^= 0x80;
      xorInto(state, finalKey);
    }
    state = cipher.update(state);
  }
  cipher.final();
  return new Uint8Array(state);
}

function s2v(key, aad, plaintext) {
  // This profile has exactly one AD component, even for zero-length AD.
  const combined = double(cmac(key, new Uint8Array(blockSize)));
  xorInto(combined, cmac(key, aad));
  if (plaintext.length >= blockSize) return cmac(key, plaintext, combined);

  const padded = double(combined);
  for (let index = 0; index < plaintext.length; index++) padded[index] ^= plaintext[index];
  padded[plaintext.length] ^= 0x80;
  return cmac(key, padded);
}

function siv(width, key, aad, input, opening) {
  const macKey = key.subarray(0, width);
  const encKey = key.subarray(width);
  const tag = opening ? input.subarray(0, blockSize) : s2v(macKey, aad, input);
  const counter = new Uint8Array(tag);
  counter[8] &= 0x7f;
  counter[12] &= 0x7f;
  const payload = opening ? input.subarray(blockSize) : input;
  const output = cipherBytes(`aes-${8 * width}-ctr`, encKey, counter, payload, opening);
  if (opening) {
    try {
      if (!timingSafeEqual(tag, s2v(macKey, aad, output))) throw new Error('AES-SIV authentication failed');
      return output;
    } catch (error) {
      output.fill(0);
      throw error;
    }
  }
  const packet = new Uint8Array(blockSize + output.length);
  packet.set(tag);
  packet.set(output, blockSize);
  return packet;
}

function operate(id, key, context, input, opening) {
  key = asUint8Array(key);
  context = asUint8Array(context);
  input = asUint8Array(input);
  const [mode, width] = validate(id, key, context, input, opening);
  const bits = 8 * width;
  if (mode === 'cmac') return cmac(key, input);
  if (mode === 'siv') return siv(width, key, context, input, opening);
  if (mode === 'kw') return cipherBytes(`id-aes${bits}-wrap`, key, kwIv, input, opening);
  if (mode === 'kwp') {
    const result = cipherBytes(`id-aes${bits}-wrap-pad`, key, kwpIv, input, opening);
    if (result.length > maxInputBytes && opening) {
      result.fill(0);
      throw new RangeError('Unwrapped key exceeds profile limit');
    }
    return result;
  }
  return cipherBytes(`aes-${bits}-${mode}`, key, context, input, opening);
}

export function seal(id, key, context, input) {
  return operate(id, key, context, input, false);
}

export function open(id, key, context, input) {
  return operate(id, key, context, input, true);
}

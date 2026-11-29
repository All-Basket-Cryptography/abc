import { createCipheriv, createDecipheriv } from 'node:crypto';
import { asUint8Array } from '../../../inputs/bytes.mts';

const MAX_LENGTH = 0x7fffffff;
const TAG_BYTES = 16;
const CIPHER = 'chacha20-poly1305';

function quarter(state: Uint32Array, a: number, b: number, c: number, d: number): void {
  const rotate = (word: number, amount: number) => (word << amount) | (word >>> (32 - amount));
  state[a] += state[b];
  state[d] = rotate(state[d] ^ state[a], 16);
  state[c] += state[d];
  state[b] = rotate(state[b] ^ state[c], 12);
  state[a] += state[b];
  state[d] = rotate(state[d] ^ state[a], 8);
  state[c] += state[d];
  state[b] = rotate(state[b] ^ state[c], 7);
}

function hchacha20(key: Uint8Array, nonce: Uint8Array): Buffer {
  const words = new Uint32Array(16);
  const keyView = new DataView(key.buffer, key.byteOffset, key.byteLength);
  const nonceView = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  words.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) words[i + 4] = keyView.getUint32(4 * i, true);
  for (let i = 0; i < 4; i++) words[i + 12] = nonceView.getUint32(4 * i, true);
  for (let i = 0; i < 10; i++) {
    quarter(words, 0, 4, 8, 12);
    quarter(words, 1, 5, 9, 13);
    quarter(words, 2, 6, 10, 14);
    quarter(words, 3, 7, 11, 15);
    quarter(words, 0, 5, 10, 15);
    quarter(words, 1, 6, 11, 12);
    quarter(words, 2, 7, 8, 13);
    quarter(words, 3, 4, 9, 14);
  }
  const subkey = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((word, index) => {
    subkey.writeUInt32LE(words[word], 4 * index);
  });
  words.fill(0);
  return subkey;
}

function parameters(key: Uint8Array, nonce: Uint8Array) {
  const secret = asUint8Array(key);
  const iv = asUint8Array(nonce);
  if (secret.length !== 32 || iv.length !== 24) throw new RangeError('Expected a 32-byte key and a 24-byte nonce');
  return { secret, iv };
}

export function xor(key: Uint8Array, nonce: Uint8Array, counter: number, input: Uint8Array): Buffer {
  const { secret, iv } = parameters(key, nonce);
  const data = asUint8Array(input);
  if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) throw new RangeError('Expected a uint32 counter');
  if (data.length > MAX_LENGTH || Math.ceil(data.length / 64) > 0x100000000 - counter) {
    throw new RangeError('Input exceeds the XChaCha20 stream bounds');
  }
  const subkey = hchacha20(secret, iv);
  try {
    // EVP_chacha20 uses a 64-bit counter. Its high word remains zero for every admitted block.
    const inner = Buffer.alloc(16);
    inner.writeUInt32LE(counter);
    inner.set(iv.subarray(16), 8);
    const cipher = createCipheriv('chacha20', subkey, inner);
    return Buffer.concat([cipher.update(data), cipher.final()]);
  } finally {
    subkey.fill(0);
  }
}

function aeadInputs(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, input: Uint8Array, opening: boolean) {
  const { secret, iv } = parameters(key, nonce);
  const header = asUint8Array(aad);
  const data = asUint8Array(input);
  if (header.length > MAX_LENGTH || data.length > MAX_LENGTH - (opening ? 0 : TAG_BYTES)) {
    throw new RangeError('Input exceeds the XChaCha20-Poly1305 bounds');
  }
  const inner = Buffer.alloc(12);
  inner.set(iv.subarray(16), 4);
  return { secret, iv, header, data, inner };
}

export function seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Buffer {
  const { secret, iv, header, data, inner } = aeadInputs(key, nonce, aad, plaintext, false);
  const subkey = hchacha20(secret, iv);
  try {
    const cipher = createCipheriv(CIPHER, subkey, inner, { authTagLength: TAG_BYTES });
    cipher.setAAD(header, { plaintextLength: data.length });
    return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  } finally {
    subkey.fill(0);
  }
}

export function open(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, packet: Uint8Array): Buffer | null {
  const { secret, iv, header, data, inner } = aeadInputs(key, nonce, aad, packet, true);
  if (data.length < TAG_BYTES) return null;
  const length = data.length - TAG_BYTES;
  const subkey = hchacha20(secret, iv);
  let unverified: Buffer | undefined;
  let final: Buffer | undefined;
  try {
    const cipher = createDecipheriv(CIPHER, subkey, inner, { authTagLength: TAG_BYTES });
    cipher.setAuthTag(data.subarray(length));
    cipher.setAAD(header, { plaintextLength: length });
    unverified = cipher.update(data.subarray(0, length));
    try {
      final = cipher.final();
    } catch (error) {
      // Node 24.12.0 uses this exact error for authentication rejection.
      if (error instanceof Error && error.message === 'Unsupported state or unable to authenticate data' &&
          !('code' in error) && !('opensslErrorStack' in error)) return null;
      throw error;
    }
    return Buffer.concat([unverified, final]);
  } finally {
    unverified?.fill(0);
    final?.fill(0);
    subkey.fill(0);
  }
}

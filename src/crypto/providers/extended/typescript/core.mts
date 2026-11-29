import {
  createCipheriv, createDecipheriv, createHash, createHmac, pbkdf2Sync,
} from 'node:crypto';
import { asUint8Array } from '../../../inputs/bytes.mts';

const MAX_BITS_AS_BYTES = 0x7fffffff >>> 3;
const MAX_PROVIDER_LENGTH = 0x7fffffff;
const TAG_LENGTH = 16;

const digests = new Map([
  ['sha224', 'sha224'],
  ['sha384', 'sha384'],
  ['sha512-224', 'sha512-224'],
  ['sha512-256', 'sha512-256'],
  ['sha3-224', 'sha3-224'],
  ['sha3-384', 'sha3-384'],
  ['sha3-512', 'sha3-512'],
  ['blake2s', 'blake2s256'],
]);

const macs = new Map([
  ['hmac-sha384', 'sha384'],
  ['hmac-sha512', 'sha512'],
  ['hmac-sha3-256', 'sha3-256'],
  ['hmac-sha3-512', 'sha3-512'],
]);

const pbkdf2Digests = new Map([
  ['pbkdf2-hmac-sha384', 'sha384'],
  ['pbkdf2-hmac-sha512', 'sha512'],
]);
const blockCiphers = new Map<string, readonly [string, number]>([
  ['aes128', ['aes-128-ecb', 16]],
  ['aes192', ['aes-192-ecb', 24]],
]);
const hkdfs = new Map<string, readonly [string, number]>([
  ['hkdf-sha384', ['sha384', 48]],
  ['hkdf-sha512', ['sha512', 64]],
]);

function enabled<T>(profiles: ReadonlyMap<string, T>, profile: string): T {
  const match = profiles.get(profile);
  if (match === undefined) throw new RangeError(`Unsupported profile ${profile}`);
  return match;
}

function byteCount(value: number | undefined, minimum: number, maximum: number): number {
  if (value === undefined || !Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new RangeError(`Expected an integer between ${minimum} and ${maximum}`);
  }
  return value;
}

function bytes(value: unknown, width?: number): Uint8Array {
  const view = asUint8Array(value);
  if (width !== undefined && view.length !== width) {
    throw new RangeError(`Expected ${width} bytes`);
  }
  return view;
}

function gcmInputs(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array) {
  const header = bytes(aad);
  byteCount(header.length, 0, MAX_PROVIDER_LENGTH);
  return { header, keyBytes: bytes(key, 16), nonceBytes: bytes(nonce, 12) };
}

export function digest(profile: string, input: Uint8Array, length?: number): Uint8Array {
  const message = bytes(input);
  if (profile === 'shake128') {
    return createHash('shake128', { outputLength: byteCount(length, 0, MAX_BITS_AS_BYTES) })
      .update(message).digest();
  }
  if (length !== undefined) throw new RangeError('Fixed digest profiles determine their output width');
  return createHash(enabled(digests, profile)).update(message).digest();
}

export function authenticate(profile: string, key: Uint8Array, input: Uint8Array): Uint8Array {
  return createHmac(enabled(macs, profile), bytes(key)).update(bytes(input)).digest();
}

export function hkdf(profile: string, ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const [algorithm, width] = enabled(hkdfs, profile);
  const count = byteCount(length, 0, 255 * width);
  const saltBytes = bytes(salt);
  const context = bytes(info);
  const key = createHmac(algorithm, saltBytes.length ? saltBytes : Buffer.alloc(width))
    .update(bytes(ikm)).digest();
  const output = new Uint8Array(count);
  let previous = Buffer.alloc(0);
  try {
    for (let offset = 0; offset < count; offset += width) {
      const next = createHmac(algorithm, key).update(previous).update(context)
        .update(Buffer.of(offset / width + 1)).digest();
      previous.fill(0);
      previous = next;
      output.set(next.subarray(0, Math.min(width, count - offset)), offset);
    }
    return output;
  } finally {
    key.fill(0);
    previous.fill(0);
  }
}

export function pbkdf2(profile: string, password: Uint8Array, salt: Uint8Array, iterations: number, length: number): Uint8Array {
  const count = byteCount(length, 1, MAX_BITS_AS_BYTES);
  const rounds = byteCount(iterations, 1, MAX_PROVIDER_LENGTH);
  return pbkdf2Sync(bytes(password), bytes(salt), rounds, count, enabled(pbkdf2Digests, profile));
}

export function aesBlock(profile: string, key: Uint8Array, block: Uint8Array, decrypt = false): Uint8Array {
  const [algorithm, width] = enabled(blockCiphers, profile);
  const transform = (decrypt ? createDecipheriv : createCipheriv)(algorithm, bytes(key, width), null);
  transform.setAutoPadding(false);
  return Buffer.concat([transform.update(bytes(block, 16)), transform.final()]);
}

export function seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const { header, keyBytes, nonceBytes } = gcmInputs(key, nonce, aad);
  const payload = bytes(plaintext);
  byteCount(payload.length, 0, MAX_PROVIDER_LENGTH);
  const cipher = createCipheriv('aes-128-gcm', keyBytes, nonceBytes, { authTagLength: TAG_LENGTH });
  cipher.setAAD(header);
  return Buffer.concat([cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
}

function isAuthenticationFailure(error: unknown): boolean {
  // Distinguish the Node 24 authentication error from provider failures.
  return error instanceof Error && error.message === 'Unsupported state or unable to authenticate data' &&
    !('code' in error) && !('opensslErrorStack' in error);
}

export function openAuthenticated(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, packet: Uint8Array): Uint8Array | null {
  const { header, keyBytes, nonceBytes } = gcmInputs(key, nonce, aad);
  const sealed = bytes(packet);
  if (sealed.length < TAG_LENGTH) return null;
  const length = byteCount(sealed.length - TAG_LENGTH, 0, MAX_PROVIDER_LENGTH);
  const decipher = createDecipheriv('aes-128-gcm', keyBytes, nonceBytes, { authTagLength: TAG_LENGTH });
  decipher.setAAD(header);
  decipher.setAuthTag(sealed.subarray(length));
  const first = decipher.update(sealed.subarray(0, length));
  let last: Buffer | undefined;
  try {
    try {
      last = decipher.final();
    } catch (error) {
      if (isAuthenticationFailure(error)) return null;
      throw error;
    }
    return Buffer.concat([first, last]);
  } finally {
    first.fill(0);
    last?.fill(0);
  }
}

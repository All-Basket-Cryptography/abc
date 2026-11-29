import { createHash, createHmac, pbkdf2Sync } from 'node:crypto';
import { ByteSponge } from '../../../../crypto/hash/keccak-p1600/impl/javascript/keccak.mjs';

const digestNames = ['sha1', 'sm3', 'ripemd160'];
const macNames = ['sha1', 'sm3', 'ripemd160', 'sha224', 'sha512-224', 'sha512-256', 'sha3-224', 'sha3-384'];
const otpNames = ['sha1', 'sha1', 'sha256', 'sha512'];
const expandProfiles = [['sha3-256', 32], ['sha3-512', 64], ['sm3', 32]];
const maxNativeLength = 0x7fffffff;
const maxCounter = (1n << 64n) - 1n;

function bytes(value) {
  if (!(value instanceof Uint8Array)) throw new TypeError('Expected Uint8Array input');
  if (value.length > maxNativeLength) throw new RangeError('Input is too long');
  return value;
}

function includedSize(size, min, max) {
  if (!Number.isInteger(size) || size < min || size > max) {
    throw new RangeError('Invalid output size');
  }
}

function otp(name, key, factor, digits, useTime) {
  includedSize(digits, 6, 8);
  if (key.length < 16) throw new RangeError('OTP requires at least 16 key bytes');
  if (typeof factor !== 'bigint' || factor < 0n || factor > maxCounter) {
    throw new RangeError('OTP moving factor must be an unsigned 64-bit integer');
  }
  const count = Buffer.alloc(8);
  count.writeBigUInt64BE(useTime ? factor / 30n : factor);
  const mac = createHmac(name, key).update(count).digest();
  const offset = mac[mac.length - 1] & 15;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % (10 ** digits);
  mac.fill(0);
  return Uint8Array.from(Buffer.from(String(code).padStart(digits, '0'), 'ascii'));
}

function hkdf(name, width, key, salt, context, length) {
  includedSize(length, 0, 255 * width);
  const output = new Uint8Array(length);
  if (!length) return output;
  const pseudorandomKey = createHmac(name, salt.length ? salt : Buffer.alloc(width))
    .update(key).digest();
  const counter = Uint8Array.of(1);
  let previous = Buffer.alloc(0);
  try {
    for (let offset = 0; offset < length; offset += width) {
      const block = createHmac(name, pseudorandomKey)
        .update(previous).update(context).update(counter).digest();
      previous.fill(0);
      previous = block;
      output.set(block.subarray(0, Math.min(width, length - offset)), offset);
      counter[0]++;
    }
    return output;
  } finally {
    previous.fill(0);
    pseudorandomKey.fill(0);
  }
}

/** Evaluate the profile selected by the algorithm facade. */
export function run(id, key, input, context, factor, size) {
  bytes(key);
  bytes(input);
  bytes(context);
  if (!Number.isInteger(id) || id < 1 || id > 20) throw new RangeError('Unknown interop profile');
  if (id <= 3) return Uint8Array.from(createHash(digestNames[id - 1]).update(input).digest());
  if (id === 4) {
    const sponge = new ByteSponge(136, 24);
    sponge.update(input);
    return sponge.reader(0x01).read(32);
  }
  if (id <= 12) {
    return Uint8Array.from(createHmac(macNames[id - 5], key).update(input).digest());
  }
  if (id <= 16) return otp(otpNames[id - 13], key, factor, size, id !== 13);
  if (id === 17) {
    includedSize(size, 1, maxNativeLength);
    if (typeof factor !== 'bigint' || factor < 1n || factor > BigInt(maxNativeLength)) {
      throw new RangeError('Invalid PBKDF2 round count');
    }
    return Uint8Array.from(pbkdf2Sync(key, input, Number(factor), size, 'sha1'));
  }
  const [name, width] = expandProfiles[id - 18];
  return hkdf(name, width, key, input, context, size);
}

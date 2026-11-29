import { createHash, createHmac } from 'node:crypto';
import { asUint8Array } from '../../../inputs/bytes.mjs';
import { kmac } from '../../sponge/javascript/keccak-profiles.mjs';

const MAX_BYTES = 0x1fffffff;
const PROFILES = {
  sha256: { width: 32, blockWidth: 64 },
  sha384: { width: 48, blockWidth: 128 },
  sha512: { width: 64, blockWidth: 128 },
  'sha3-256': { width: 32, blockWidth: 136 },
};
const ZERO_SALT = new Uint8Array(136);
const LABEL_PREFIX = Uint8Array.of(0x74, 0x6c, 0x73, 0x31, 0x33, 0x20);

function outputLength(length, maximum = MAX_BYTES) {
  if (!Number.isInteger(length) || length < 1 || length > maximum) {
    throw new RangeError('Requested output length is outside the profile limit');
  }
}

function nonempty(data) {
  const input = asUint8Array(data);
  if (input.length === 0) throw new RangeError('Key or shared secret is empty');
  return input;
}

function deriveBlocks(length, width, digest) {
  const output = new Uint8Array(length);
  const counter = new Uint8Array(4);
  const counterView = new DataView(counter.buffer);
  for (let offset = 0, index = 1; offset < length; offset += width, index += 1) {
    counterView.setUint32(0, index, false);
    const block = digest(counter);
    output.set(block.subarray(0, length - offset), offset);
    block.fill(0);
  }
  return output;
}

export function counterHmac(hash, key, fixedInfo, length) {
  outputLength(length);
  key = nonempty(key);
  fixedInfo = asUint8Array(fixedInfo);
  return deriveBlocks(length, PROFILES[hash].width, counter =>
    createHmac(hash, key).update(counter).update(fixedInfo).digest());
}

export function oneStep(hash, secret, info, length) {
  outputLength(length);
  secret = nonempty(secret);
  info = asUint8Array(info);
  return deriveBlocks(length, PROFILES[hash].width, counter =>
    createHash(hash).update(counter).update(secret).update(info).digest());
}

export function oneStepHmac(hash, secret, info, salt, length) {
  outputLength(length);
  secret = nonempty(secret);
  info = asUint8Array(info);
  salt = asUint8Array(salt);
  const { width, blockWidth } = PROFILES[hash];
  const key = salt.length === 0 ? ZERO_SALT.subarray(0, blockWidth) : salt;
  return deriveBlocks(length, width, counter =>
    createHmac(hash, key).update(counter).update(secret).update(info).digest());
}

export function x963(hash, secret, info, length) {
  outputLength(length);
  const initial = createHash(hash).update(nonempty(secret));
  info = asUint8Array(info);
  return deriveBlocks(length, PROFILES[hash].width, counter =>
    initial.copy().update(counter).update(info).digest());
}

function tlsInfo(label, context, length) {
  label = asUint8Array(label);
  context = asUint8Array(context);
  if (label.length < 1 || label.length > 249 || context.length > 255) {
    throw new RangeError('TLS label or context length is outside the profile limit');
  }
  const labelLength = LABEL_PREFIX.length + label.length;
  const framed = new Uint8Array(4 + labelLength + context.length);
  new DataView(framed.buffer).setUint16(0, length, false);
  framed[2] = labelLength;
  framed.set(LABEL_PREFIX, 3);
  framed.set(label, 3 + LABEL_PREFIX.length);
  framed[3 + labelLength] = context.length;
  framed.set(context, 4 + labelLength);
  return framed;
}

export function tlsExpandLabel(
  hash, secret, label, context, length,
) {
  const { width } = PROFILES[hash];
  outputLength(length, 255 * width);
  secret = asUint8Array(secret);
  if (secret.length !== width) throw new RangeError('TLS secret length must equal the digest length');
  const framed = tlsInfo(label, context, length);
  const output = new Uint8Array(length);
  const count = new Uint8Array(1);
  let previous = Buffer.alloc(0);
  try {
    for (let offset = 0, index = 1; offset < length; offset += width, index += 1) {
      count[0] = index;
      const block = createHmac(hash, secret).update(previous).update(framed).update(count).digest();
      previous.fill(0);
      previous = block;
      output.set(block.subarray(0, length - offset), offset);
    }
  } finally {
    previous.fill(0);
  }
  return output;
}

export function kmacDerive(
  rate, minimumKey, key, label, context, length,
) {
  outputLength(length);
  key = asUint8Array(key);
  if (key.length < minimumKey) throw new RangeError('Key is shorter than the profile minimum');
  return kmac(rate, false, key, context, label, length);
}

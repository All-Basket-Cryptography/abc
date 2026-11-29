import { asUint8Array } from '../../../inputs/bytes.mts';

// SP 800-232 uses little-endian 64-bit words. Each half has five lanes.
const FIRST_ROTATION = [19, 61, 1, 10, 7];
const SECOND_ROTATION = [28, 39, 6, 17, 41];

function rotateLow(low: number, high: number, distance: number) {
  const shift = distance & 31;
  const left = distance < 32 ? low : high;
  const right = distance < 32 ? high : low;
  return (left >>> shift) | (right << (32 - shift));
}

function substitute(lanes: Uint32Array) {
  const a = lanes[0] ^ lanes[4];
  const b = lanes[1];
  const c = lanes[2] ^ b;
  const d = lanes[3];
  const e = lanes[4] ^ d;
  const s0 = a ^ (~b & c);
  const s1 = b ^ (~c & d);
  const s2 = c ^ (~d & e);
  const s3 = d ^ (~e & a);
  const s4 = e ^ (~a & b);
  lanes[0] = s0 ^ s4;
  lanes[1] = s1 ^ s0;
  lanes[2] = ~s2;
  lanes[3] = s3 ^ s2;
  lanes[4] = s4;
}

function permute(low: Uint32Array, high: Uint32Array) {
  for (let round = 0; round < 12; round += 1) {
    low[2] ^= 0xf0 - 15 * round;
    substitute(low);
    substitute(high);
    for (let i = 0; i < 5; i += 1) {
      const left = low[i];
      const right = high[i];
      const first = FIRST_ROTATION[i];
      const second = SECOND_ROTATION[i];
      low[i] = left ^ rotateLow(left, right, first) ^ rotateLow(left, right, second);
      high[i] = right ^ rotateLow(right, left, first) ^ rotateLow(right, left, second);
    }
  }
}

function initialized(ivLow: number, ivHigh: number) {
  const low = Uint32Array.of(ivLow, 0, 0, 0, 0);
  const high = Uint32Array.of(ivHigh, 0, 0, 0, 0);
  permute(low, high);
  return { low, high };
}

const HASH_IV = initialized(0x00cc0002, 0x00000801);
const XOF_IV = initialized(0x00cc0003, 0x00000800);

function digest(message: Uint8Array, length: number, initial: ReturnType<typeof initialized>) {
  message = asUint8Array(message);
  const low = initial.low.slice();
  const high = initial.high.slice();
  const input = new DataView(message.buffer, message.byteOffset, message.byteLength);
  let offset = 0;
  while (offset + 8 <= message.length) {
    low[0] ^= input.getUint32(offset, true);
    high[0] ^= input.getUint32(offset + 4, true);
    permute(low, high);
    offset += 8;
  }
  const block = new Uint8Array(8);
  block.set(message.subarray(offset));
  block[message.length - offset] = 1;
  const tail = new DataView(block.buffer);
  low[0] ^= tail.getUint32(0, true);
  high[0] ^= tail.getUint32(4, true);
  permute(low, high);

  const result = new Uint8Array(length);
  const output = new DataView(result.buffer);
  offset = 0;
  for (; offset + 8 <= length; offset += 8) {
    if (offset > 0) permute(low, high);
    output.setUint32(offset, low[0], true);
    output.setUint32(offset + 4, high[0], true);
  }
  if (offset < length) {
    if (offset > 0) permute(low, high);
    tail.setUint32(0, low[0], true);
    tail.setUint32(4, high[0], true);
    result.set(block.subarray(0, length - offset), offset);
  }
  return result;
}

export function asconHash256(message: Uint8Array) {
  return digest(message, 32, HASH_IV);
}

export function asconXof128(message: Uint8Array, length: number) {
  if (!Number.isSafeInteger(length) || length < 1) throw new RangeError('Invalid Ascon-XOF128 output length');
  return digest(message, length, XOF_IV);
}

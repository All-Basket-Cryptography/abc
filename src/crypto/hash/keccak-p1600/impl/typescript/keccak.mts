// FIPS 202 Keccak-p[1600,n] in low/high 32-bit words, lane x + 5*y.
import { asUint8Array, asUint32Array } from '../../../../../internal/inputs/bytes.mts';

export const RATE = 136;
const ROTATION = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];
const PI = [
  0, 10, 20, 5, 15,
  16, 1, 11, 21, 6,
  7, 17, 2, 12, 22,
  23, 8, 18, 3, 13,
  14, 24, 9, 19, 4,
];
const ROUND_CONSTANTS = Uint32Array.of(
  0x00000001, 0x00000000, 0x00008082, 0x00000000, 0x0000808a, 0x80000000,
  0x80008000, 0x80000000, 0x0000808b, 0x00000000, 0x80000001, 0x00000000,
  0x80008081, 0x80000000, 0x00008009, 0x80000000, 0x0000008a, 0x00000000,
  0x00000088, 0x00000000, 0x80008009, 0x00000000, 0x8000000a, 0x00000000,
  0x8000808b, 0x00000000, 0x0000008b, 0x80000000, 0x00008089, 0x80000000,
  0x00008003, 0x80000000, 0x00008002, 0x80000000, 0x00000080, 0x80000000,
  0x0000800a, 0x00000000, 0x8000000a, 0x80000000, 0x80008081, 0x80000000,
  0x00008080, 0x80000000, 0x80000001, 0x00000000, 0x80008008, 0x80000000,
);

function rotateInto(target: Uint32Array, index: number, low: number, high: number, count: number) {
  if (count >= 32) {
    const swap = low;
    low = high;
    high = swap;
    count -= 32;
  }
  if (count === 0) {
    target[index] = low;
    target[index + 1] = high;
  } else {
    target[index] = (low << count) | (high >>> (32 - count));
    target[index + 1] = (high << count) | (low >>> (32 - count));
  }
}

function makeScratch() {
  return { moved: new Uint32Array(50), parity: new Uint32Array(10), theta: new Uint32Array(10) };
}

function permuteWords(lanes: Uint32Array, { moved, parity, theta }: ReturnType<typeof makeScratch>, roundStart = 0) {
  for (let round = roundStart; round < 48; round += 2) {
    for (let i = 0; i < 10; i += 1) {
      parity[i] = lanes[i] ^ lanes[i + 10] ^ lanes[i + 20] ^ lanes[i + 30] ^ lanes[i + 40];
    }
    for (let i = 0; i < 10; i += 2) {
      const previous = (i + 8) % 10;
      const next = (i + 2) % 10;
      theta[i] = parity[previous] ^ (parity[next] << 1) ^ (parity[next + 1] >>> 31);
      theta[i + 1] = parity[previous + 1] ^ (parity[next + 1] << 1) ^ (parity[next] >>> 31);
    }
    for (let row = 0; row < 50; row += 10) {
      for (let i = 0; i < 10; i += 2) {
        const index = row + i;
        const lane = index >>> 1;
        rotateInto(moved, 2 * PI[lane], lanes[index] ^ theta[i],
          lanes[index + 1] ^ theta[i + 1], ROTATION[lane]);
      }
    }
    for (let row = 0; row < 50; row += 10) {
      for (let i = 0; i < 6; i += 1) {
        lanes[row + i] = moved[row + i] ^ (~moved[row + i + 2] & moved[row + i + 4]);
      }
      for (let i = 6; i < 8; i += 1) {
        lanes[row + i] = moved[row + i] ^ (~moved[row + i + 2] & moved[row + i - 6]);
      }
      for (let i = 8; i < 10; i += 1) {
        lanes[row + i] = moved[row + i] ^ (~moved[row + i - 8] & moved[row + i - 6]);
      }
    }
    lanes[0] ^= ROUND_CONSTANTS[round];
    lanes[1] ^= ROUND_CONSTANTS[round + 1];
  }
}

export function permute(lanes: Uint32Array) {
  const words = asUint32Array(lanes);
  if (words.length !== 50) throw new TypeError('Keccak requires 50 limbs');
  permuteWords(words, makeScratch());
}

function absorb(state: Uint32Array, input: DataView, offset: number, scratch: ReturnType<typeof makeScratch>, rate: number, roundStart: number) {
  for (let i = 0; i < rate / 4; i += 1) state[i] ^= input.getUint32(offset + 4 * i, true);
  permuteWords(state, scratch, roundStart);
}

function inputView(bytes: Uint8Array) {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

export class ByteSponge {
  #state = new Uint32Array(50);
  #scratch = makeScratch();
  #tail: Uint8Array;
  #rate: number;
  #roundStart: number;
  #used = 0;

  constructor(rate: number, rounds: number) {
    if (rate !== 136 && rate !== 168) throw new RangeError('Unsupported Keccak rate');
    if (rounds !== 12 && rounds !== 24) throw new RangeError('Unsupported Keccak round count');
    this.#rate = rate;
    this.#roundStart = 2 * (24 - rounds);
    this.#tail = new Uint8Array(rate);
  }

  update(input: Uint8Array) {
    input = asUint8Array(input);
    const view = inputView(input);
    let offset = 0;
    if (this.#used !== 0) {
      offset = Math.min(input.length, this.#rate - this.#used);
      this.#tail.set(input.subarray(0, offset), this.#used);
      this.#used += offset;
      if (this.#used < this.#rate) return;
      absorb(this.#state, inputView(this.#tail), 0, this.#scratch, this.#rate, this.#roundStart);
    }
    while (input.length - offset >= this.#rate) {
      absorb(this.#state, view, offset, this.#scratch, this.#rate, this.#roundStart);
      offset += this.#rate;
    }
    this.#tail.set(input.subarray(offset));
    this.#used = input.length - offset;
  }

  reader(domain: number) {
    if (!Number.isInteger(domain) || domain < 1 || domain > 0x7f) throw new RangeError('Unsupported Keccak domain');
    const state = this.#state.slice();
    const final = new Uint8Array(this.#rate);
    final.set(this.#tail.subarray(0, this.#used));
    final[this.#used] = domain;
    final[this.#rate - 1] |= 0x80;
    absorb(state, inputView(final), 0, this.#scratch, this.#rate, this.#roundStart);
    return new Reader(state, this.#rate, this.#roundStart);
  }
}

export class Sponge extends ByteSponge {
  constructor() {
    super(RATE, 24);
  }

  reader(domain: 0x06 | 0x1f) {
    if (domain !== 0x06 && domain !== 0x1f) throw new RangeError('Unsupported Keccak domain');
    return super.reader(domain);
  }
}

class Reader {
  #state: Uint32Array;
  #encoded: Uint8Array;
  #rate: number;
  #roundStart: number;
  #cursor = 0;
  #scratch: ReturnType<typeof makeScratch> | undefined;

  constructor(state: Uint32Array, rate: number, roundStart: number) {
    this.#state = state;
    this.#rate = rate;
    this.#roundStart = roundStart;
    this.#encoded = new Uint8Array(rate);
    this.#encode();
  }

  #encode() {
    const output = inputView(this.#encoded);
    for (let i = 0; i < this.#rate / 4; i += 1) output.setUint32(4 * i, this.#state[i], true);
  }

  readInto(output: Uint8Array) {
    output = asUint8Array(output);
    for (let offset = 0; offset < output.length;) {
      if (this.#cursor === this.#rate) {
        this.#scratch ??= makeScratch();
        permuteWords(this.#state, this.#scratch, this.#roundStart);
        this.#encode();
        this.#cursor = 0;
      }
      const count = Math.min(this.#rate - this.#cursor, output.length - offset);
      output.set(this.#encoded.subarray(this.#cursor, this.#cursor + count), offset);
      this.#cursor += count;
      offset += count;
    }
    return output.length;
  }

  read(size: number) {
    if (!Number.isSafeInteger(size) || size < 0) throw new RangeError('Invalid SHAKE output length');
    const result = new Uint8Array(size);
    this.readInto(result);
    return result;
  }
}

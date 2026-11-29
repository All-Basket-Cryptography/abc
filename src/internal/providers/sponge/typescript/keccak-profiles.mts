import { ByteSponge } from '../../../../crypto/hash/keccak-p1600/impl/typescript/keccak.mts';
import { asUint8Array } from '../../../inputs/bytes.mts';

const SHAKE = 0x1f;
const CSHAKE = 0x04;
const TREE_CHUNK = 8192;
const ZEROES = new Uint8Array(168);
const DIVIDER = Uint8Array.of(3, 0, 0, 0, 0, 0, 0, 0);
const TERMINATOR = Uint8Array.of(0xff, 0xff);
const encoder = new TextEncoder();
const KMAC = encoder.encode('KMAC');
const TUPLE = encoder.encode('TupleHash');
const PARALLEL = encoder.encode('ParallelHash');

function checkLength(length: number, minimum = 0) {
  if (!Number.isSafeInteger(length) || length < minimum) throw new RangeError('Invalid output length');
}

function encoded(value: bigint, position: 'left' | 'right' | 'tree') {
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.push(Number(value & 0xffn));
    value >>= 8n;
  }
  if (bytes.length === 0 && position !== 'tree') bytes.push(0);
  bytes.reverse();
  if (position === 'left') bytes.unshift(bytes.length);
  else bytes.push(bytes.length);
  return Uint8Array.from(bytes);
}

function encodeString(sponge: ByteSponge, data: Uint8Array) {
  const prefix = encoded(BigInt(data.length) * 8n, 'left');
  sponge.update(prefix);
  sponge.update(data);
  return prefix.length + data.length;
}

function bytepad(sponge: ByteSponge, rate: number, ...strings: Uint8Array[]) {
  const prefix = encoded(BigInt(rate), 'left');
  sponge.update(prefix);
  let size = prefix.length;
  for (const data of strings) size += encodeString(sponge, data);
  sponge.update(ZEROES.subarray(0, (rate - size % rate) % rate));
}

function xof(rate: number, rounds: number, input: Uint8Array, domain: number, length: number) {
  const sponge = new ByteSponge(rate, rounds);
  sponge.update(input);
  return sponge.reader(domain).read(length);
}

export function cshake(rate: number, message: Uint8Array, name: Uint8Array, custom: Uint8Array, length: number) {
  checkLength(length);
  name = asUint8Array(name);
  custom = asUint8Array(custom);
  if (name.length === 0 && custom.length === 0) return xof(rate, 24, message, SHAKE, length);
  const sponge = new ByteSponge(rate, 24);
  bytepad(sponge, rate, name, custom);
  sponge.update(message);
  return sponge.reader(CSHAKE).read(length);
}

function finish(sponge: ByteSponge, length: number, extendable: boolean) {
  sponge.update(encoded(extendable ? 0n : BigInt(length) * 8n, 'right'));
  return sponge.reader(CSHAKE).read(length);
}

export function kmac(rate: number, extendable: boolean, key: Uint8Array, message: Uint8Array, custom: Uint8Array, length: number) {
  checkLength(length);
  const sponge = new ByteSponge(rate, 24);
  bytepad(sponge, rate, KMAC, asUint8Array(custom));
  bytepad(sponge, rate, asUint8Array(key));
  sponge.update(message);
  return finish(sponge, length, extendable);
}

export function tuplehash(rate: number, extendable: boolean, items: readonly Uint8Array[], custom: Uint8Array, length: number) {
  checkLength(length);
  const sponge = new ByteSponge(rate, 24);
  bytepad(sponge, rate, TUPLE, asUint8Array(custom));
  for (const item of items) encodeString(sponge, asUint8Array(item));
  return finish(sponge, length, extendable);
}

export function parallelhash(
  rate: number, extendable: boolean, message: Uint8Array, blockSize: number, custom: Uint8Array, length: number,
) {
  checkLength(length);
  if (!Number.isSafeInteger(blockSize) || blockSize < 1) throw new RangeError('Invalid ParallelHash block size');
  message = asUint8Array(message);
  const sponge = new ByteSponge(rate, 24);
  bytepad(sponge, rate, PARALLEL, asUint8Array(custom));
  sponge.update(encoded(BigInt(blockSize), 'left'));
  const chainingLength = rate === 168 ? 32 : 64;
  let blocks = 0;
  for (let offset = 0; offset < message.length;) {
    const block = message.subarray(offset, offset + blockSize);
    sponge.update(xof(rate, 24, block, SHAKE, chainingLength));
    offset += block.length;
    blocks += 1;
  }
  sponge.update(encoded(BigInt(blocks), 'right'));
  return finish(sponge, length, extendable);
}

export function turboshake(rate: number, message: Uint8Array, domain: number, length: number) {
  checkLength(length, 1);
  if (!Number.isInteger(domain) || domain < 1 || domain > 0x7f) throw new RangeError('Invalid TurboSHAKE domain');
  return xof(rate, 12, message, domain, length);
}

export function kangaroo(rate: number, message: Uint8Array, custom: Uint8Array, length: number) {
  checkLength(length, 1);
  message = asUint8Array(message);
  custom = asUint8Array(custom);
  const suffix = encoded(BigInt(custom.length), 'tree');
  const parts = [message, custom, suffix];
  const root = new ByteSponge(rate, 12);
  if (message.length + custom.length + suffix.length <= TREE_CHUNK) {
    for (const part of parts) root.update(part);
    return root.reader(0x07).read(length);
  }

  const chainingLength = rate === 168 ? 32 : 64;
  let node = root;
  let remaining = TREE_CHUNK;
  let leaves = 0;
  for (const part of parts) {
    for (let offset = 0; offset < part.length;) {
      if (remaining === 0) {
        if (node === root) root.update(DIVIDER);
        else {
          root.update(node.reader(0x0b).read(chainingLength));
          leaves += 1;
        }
        node = new ByteSponge(rate, 12);
        remaining = TREE_CHUNK;
      }
      const count = Math.min(remaining, part.length - offset);
      node.update(part.subarray(offset, offset + count));
      offset += count;
      remaining -= count;
    }
  }
  root.update(node.reader(0x0b).read(chainingLength));
  root.update(encoded(BigInt(leaves + 1), 'tree'));
  root.update(TERMINATOR);
  return root.reader(0x06).read(length);
}

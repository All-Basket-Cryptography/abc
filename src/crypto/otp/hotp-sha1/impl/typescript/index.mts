import { run } from '../../../../../internal/providers/interop/typescript/interop.mts';

const empty = new Uint8Array();

export function generate(key: Uint8Array, counter: bigint, digits: number): Uint8Array {
  return run(13, key, empty, empty, counter, digits);
}

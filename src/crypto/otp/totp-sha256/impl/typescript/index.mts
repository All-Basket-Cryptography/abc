import { run } from '../../../../../internal/providers/interop/typescript/interop.mts';

const empty = new Uint8Array();

export function generate(key: Uint8Array, unixSeconds: bigint, digits: number): Uint8Array {
  return run(15, key, empty, empty, unixSeconds, digits);
}

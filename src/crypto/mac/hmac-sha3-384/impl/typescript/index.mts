import { run } from '../../../../../internal/providers/interop/typescript/interop.mts';

const empty = new Uint8Array();

export function authenticate(key: Uint8Array, input: Uint8Array): Uint8Array {
  return run(12, key, input, empty, 0n, 0);
}

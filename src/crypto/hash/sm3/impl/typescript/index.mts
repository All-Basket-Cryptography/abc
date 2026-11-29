import { run } from '../../../../../internal/providers/interop/typescript/interop.mts';

const empty = new Uint8Array();

export function digest(input: Uint8Array): Uint8Array {
  return run(2, empty, input, empty, 0n, 0);
}

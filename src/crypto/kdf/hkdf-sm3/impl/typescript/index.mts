import { run } from '../../../../../internal/providers/interop/typescript/interop.mts';

const empty = new Uint8Array();

export function derive(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  return run(20, ikm, salt, info, 0n, length);
}

import { run } from '../../../../../internal/providers/interop/typescript/interop.mts';

const empty = new Uint8Array();

export function derive(password: Uint8Array, salt: Uint8Array, iterations: number, length: number): Uint8Array {
  return run(17, password, salt, empty, typeof iterations === 'number' && Number.isSafeInteger(iterations) ? BigInt(iterations) : -1n, length);
}

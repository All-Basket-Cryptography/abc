import { run } from '../../../../../internal/providers/interop/javascript/interop.mjs';

const empty = new Uint8Array();

export function derive(password, salt, iterations, length) {
  return run(17, password, salt, empty, typeof iterations === 'number' && Number.isSafeInteger(iterations) ? BigInt(iterations) : -1n, length);
}

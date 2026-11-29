import { run } from '../../../../../internal/providers/interop/javascript/interop.mjs';

const empty = new Uint8Array();

export function authenticate(key, input) {
  return run(11, key, input, empty, 0n, 0);
}

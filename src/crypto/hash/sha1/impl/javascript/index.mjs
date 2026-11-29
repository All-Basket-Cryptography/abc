import { run } from '../../../../../internal/providers/interop/javascript/interop.mjs';

const empty = new Uint8Array();

export function digest(input) {
  return run(1, empty, input, empty, 0n, 0);
}

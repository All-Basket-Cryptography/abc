import { run } from '../../../../../internal/providers/interop/javascript/interop.mjs';

const empty = new Uint8Array();

export function generate(key, counter, digits) {
  return run(13, key, empty, empty, counter, digits);
}

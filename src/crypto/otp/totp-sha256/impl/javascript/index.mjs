import { run } from '../../../../../internal/providers/interop/javascript/interop.mjs';

const empty = new Uint8Array();

export function generate(key, unixSeconds, digits) {
  return run(15, key, empty, empty, unixSeconds, digits);
}

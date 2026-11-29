import { run } from '../../../../../internal/providers/interop/javascript/interop.mjs';

const empty = new Uint8Array();

export function derive(ikm, salt, info, length) {
  return run(18, ikm, salt, info, 0n, length);
}

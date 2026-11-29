import { tuplehash } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function digest(items, custom, length) {
  return tuplehash(136, false, items, custom, length);
}

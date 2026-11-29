import { tuplehash } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function digest(items, custom, length) {
  return tuplehash(168, true, items, custom, length);
}

import { tuplehash } from '../../../../../internal/providers/sponge/typescript/keccak-profiles.mts';

export function digest(items: readonly Uint8Array[], custom: Uint8Array, length: number) {
  return tuplehash(168, false, items, custom, length);
}

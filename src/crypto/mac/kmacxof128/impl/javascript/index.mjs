import { kmac } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function authenticate(key, message, custom, length) {
  return kmac(168, true, key, message, custom, length);
}

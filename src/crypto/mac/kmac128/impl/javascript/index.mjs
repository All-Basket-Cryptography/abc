import { kmac } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function authenticate(key, message, custom, length) {
  return kmac(168, false, key, message, custom, length);
}

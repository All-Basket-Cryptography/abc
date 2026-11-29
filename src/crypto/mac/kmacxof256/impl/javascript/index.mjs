import { kmac } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function authenticate(key, message, custom, length) {
  return kmac(136, true, key, message, custom, length);
}

import { turboshake } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function digest(message, domain, length) {
  return turboshake(168, message, domain, length);
}

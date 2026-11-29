import { cshake } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function digest(message, name, custom, length) {
  return cshake(168, message, name, custom, length);
}

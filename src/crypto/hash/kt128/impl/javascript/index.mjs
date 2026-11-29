import { kangaroo } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function digest(message, custom, length) {
  return kangaroo(168, message, custom, length);
}

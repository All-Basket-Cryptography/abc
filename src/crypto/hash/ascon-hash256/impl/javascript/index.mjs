import { asconHash256 } from '../../../../../internal/providers/sponge/javascript/ascon.mjs';

export function digest(message) {
  return asconHash256(message);
}

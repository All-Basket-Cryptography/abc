import { asconXof128 } from '../../../../../internal/providers/sponge/javascript/ascon.mjs';

export function digest(message, length) {
  return asconXof128(message, length);
}

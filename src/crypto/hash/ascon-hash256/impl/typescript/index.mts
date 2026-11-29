import { asconHash256 } from '../../../../../internal/providers/sponge/typescript/ascon.mts';

export function digest(message: Uint8Array) {
  return asconHash256(message);
}

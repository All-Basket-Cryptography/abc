import { asconXof128 } from '../../../../../internal/providers/sponge/typescript/ascon.mts';

export function digest(message: Uint8Array, length: number) {
  return asconXof128(message, length);
}

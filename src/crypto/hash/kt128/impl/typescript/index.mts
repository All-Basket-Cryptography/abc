import { kangaroo } from '../../../../../internal/providers/sponge/typescript/keccak-profiles.mts';

export function digest(message: Uint8Array, custom: Uint8Array, length: number) {
  return kangaroo(168, message, custom, length);
}

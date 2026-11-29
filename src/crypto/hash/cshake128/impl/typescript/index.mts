import { cshake } from '../../../../../internal/providers/sponge/typescript/keccak-profiles.mts';

export function digest(message: Uint8Array, name: Uint8Array, custom: Uint8Array, length: number) {
  return cshake(168, message, name, custom, length);
}

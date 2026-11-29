import { kmac } from '../../../../../internal/providers/sponge/typescript/keccak-profiles.mts';

export function authenticate(key: Uint8Array, message: Uint8Array, custom: Uint8Array, length: number) {
  return kmac(136, false, key, message, custom, length);
}

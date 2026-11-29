import { parallelhash } from '../../../../../internal/providers/sponge/typescript/keccak-profiles.mts';

export function digest(message: Uint8Array, blockSize: number, custom: Uint8Array, length: number) {
  return parallelhash(136, false, message, blockSize, custom, length);
}

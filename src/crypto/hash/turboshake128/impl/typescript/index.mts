import { turboshake } from '../../../../../internal/providers/sponge/typescript/keccak-profiles.mts';

export function digest(message: Uint8Array, domain: number, length: number) {
  return turboshake(168, message, domain, length);
}

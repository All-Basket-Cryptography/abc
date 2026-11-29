import { turboshake } from '../../../../../internal/providers/sponge/typescript/keccak-profiles.mts';

export function digest(message: Uint8Array, domain: number, length: number) {
  return turboshake(136, message, domain, length);
}

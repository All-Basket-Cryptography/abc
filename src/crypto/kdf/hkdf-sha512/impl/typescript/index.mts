import { hkdf as hkdfProfile } from '../../../../../internal/providers/extended/typescript/core.mts';

export function derive(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number) {
  return hkdfProfile('hkdf-sha512', ikm, salt, info, length);
}

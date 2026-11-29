import { hkdf as hkdfProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function derive(ikm, salt, info, length) {
  return hkdfProfile('hkdf-sha512', ikm, salt, info, length);
}

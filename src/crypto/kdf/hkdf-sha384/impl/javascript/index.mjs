import { hkdf as hkdfProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function derive(ikm, salt, info, length) {
  return hkdfProfile('hkdf-sha384', ikm, salt, info, length);
}

import { authenticate as authenticateProfile } from '../../../../../internal/providers/extended/typescript/core.mts';

export function authenticate(key: Uint8Array, input: Uint8Array) {
  return authenticateProfile('hmac-sha512', key, input);
}

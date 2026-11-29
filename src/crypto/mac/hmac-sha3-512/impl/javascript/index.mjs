import { authenticate as authenticateProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function authenticate(key, input) {
  return authenticateProfile('hmac-sha3-512', key, input);
}

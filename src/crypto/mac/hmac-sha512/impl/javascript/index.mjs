import { authenticate as authenticateProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function authenticate(key, input) {
  return authenticateProfile('hmac-sha512', key, input);
}

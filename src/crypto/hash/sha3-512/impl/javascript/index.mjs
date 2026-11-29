import { digest as digestProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function digest(input) {
  return digestProfile('sha3-512', input);
}

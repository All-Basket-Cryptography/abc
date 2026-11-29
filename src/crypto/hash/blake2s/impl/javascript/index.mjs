import { digest as digestProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function digest(input) {
  return digestProfile('blake2s', input);
}

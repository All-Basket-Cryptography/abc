import { digest as digestProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function digest(input, length) {
  return digestProfile('shake128', input, length);
}

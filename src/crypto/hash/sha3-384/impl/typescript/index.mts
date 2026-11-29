import { digest as digestProfile } from '../../../../../internal/providers/extended/typescript/core.mts';

export function digest(input: Uint8Array) {
  return digestProfile('sha3-384', input);
}

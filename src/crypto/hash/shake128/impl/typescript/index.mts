import { digest as digestProfile } from '../../../../../internal/providers/extended/typescript/core.mts';

export function digest(input: Uint8Array, length: number) {
  return digestProfile('shake128', input, length);
}

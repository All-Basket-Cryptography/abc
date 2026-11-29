import * as provider from '../../../../../internal/providers/aes-modes/typescript/aes-modes.mts';

const EMPTY = new Uint8Array();

export function authenticate(key: Uint8Array, input: Uint8Array): Uint8Array {
  return provider.seal(7, key, EMPTY, input);
}

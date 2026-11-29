import * as provider from '../../../../../internal/providers/aes-modes/javascript/aes-modes.mjs';

const EMPTY = new Uint8Array();

export function authenticate(key, input) {
  return provider.seal(9, key, EMPTY, input);
}

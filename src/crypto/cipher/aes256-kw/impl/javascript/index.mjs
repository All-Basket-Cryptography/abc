import * as provider from '../../../../../internal/providers/aes-modes/javascript/aes-modes.mjs';

export function seal(key, context, input) {
  return provider.seal(15, key, context, input);
}

export function open(key, context, input) {
  return provider.open(15, key, context, input);
}

import * as provider from '../../../../../internal/providers/aes-modes/javascript/aes-modes.mjs';

export function seal(key, context, input) {
  return provider.seal(1, key, context, input);
}

export function open(key, context, input) {
  return provider.open(1, key, context, input);
}

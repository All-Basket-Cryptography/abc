import * as provider from '../../../../../internal/providers/aes-modes/typescript/aes-modes.mts';

export function seal(key: Uint8Array, context: Uint8Array, input: Uint8Array): Uint8Array {
  return provider.seal(4, key, context, input);
}

export function open(key: Uint8Array, context: Uint8Array, input: Uint8Array): Uint8Array {
  return provider.open(4, key, context, input);
}

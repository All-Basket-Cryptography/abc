import { seal as sealBytes, open as openBytes } from '../javascript/aes-modes.mjs';

export function seal(id: number, key: Uint8Array, context: Uint8Array, input: Uint8Array): Uint8Array {
  return sealBytes(id, key, context, input);
}

export function open(id: number, key: Uint8Array, context: Uint8Array, input: Uint8Array): Uint8Array {
  return openBytes(id, key, context, input);
}

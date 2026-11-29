import * as provider from "../../../../../internal/providers/aes-mode-extensions/typescript/aes-mode-extensions.mts";

export function seal(key: Uint8Array, iv: Uint8Array, input: Uint8Array): Uint8Array {
  return provider.seal(16, key, iv, input);
}

export function open(key: Uint8Array, iv: Uint8Array, input: Uint8Array): Uint8Array {
  return provider.open(16, key, iv, input);
}

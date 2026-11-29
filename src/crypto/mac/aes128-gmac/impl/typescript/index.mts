import * as provider from "../../../../../internal/providers/aes-mode-extensions/typescript/aes-mode-extensions.mts";

export function authenticate(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array): Uint8Array {
  return provider.authenticate(19, key, nonce, aad);
}

export function verify(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, tag: Uint8Array): boolean {
  return provider.verify(19, key, nonce, aad, tag);
}

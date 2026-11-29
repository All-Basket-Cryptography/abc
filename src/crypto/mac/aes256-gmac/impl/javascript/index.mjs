import * as provider from "../../../../../internal/providers/aes-mode-extensions/javascript/aes-mode-extensions.mjs";

export function authenticate(key, nonce, aad) {
  return provider.authenticate(21, key, nonce, aad);
}

export function verify(key, nonce, aad, tag) {
  return provider.verify(21, key, nonce, aad, tag);
}

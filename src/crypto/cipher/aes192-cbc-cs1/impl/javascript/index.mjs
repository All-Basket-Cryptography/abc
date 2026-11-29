import * as provider from "../../../../../internal/providers/aes-mode-extensions/javascript/aes-mode-extensions.mjs";

export function seal(key, iv, input) {
  return provider.seal(11, key, iv, input);
}

export function open(key, iv, input) {
  return provider.open(11, key, iv, input);
}

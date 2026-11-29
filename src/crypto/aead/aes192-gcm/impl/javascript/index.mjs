import { seal as sealProfile, open as openProfile } from '../../../../../internal/providers/aes-aead/javascript/core.mjs';

export function seal(key, nonce, aad, plaintext) {
  return sealProfile('aes192-gcm', key, nonce, aad, plaintext);
}

export function open(key, nonce, aad, packet) {
  return openProfile('aes192-gcm', key, nonce, aad, packet);
}

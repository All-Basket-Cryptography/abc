import { seal as sealProfile, open as openProfile } from '../../../../../internal/providers/aes-aead/typescript/core.mts';

export function seal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array) {
  return sealProfile('aes256-ccm', key, nonce, aad, plaintext);
}

export function open(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, packet: Uint8Array) {
  return openProfile('aes256-ccm', key, nonce, aad, packet);
}

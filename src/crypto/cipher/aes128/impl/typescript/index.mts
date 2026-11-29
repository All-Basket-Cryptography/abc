import { aesBlock as aesBlockProfile } from '../../../../../internal/providers/extended/typescript/core.mts';

export function encrypt(key: Uint8Array, block: Uint8Array) {
  return aesBlockProfile('aes128', key, block);
}

export function decrypt(key: Uint8Array, block: Uint8Array) {
  return aesBlockProfile('aes128', key, block, true);
}

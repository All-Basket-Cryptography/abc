import { aesBlock as aesBlockProfile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function encrypt(key, block) {
  return aesBlockProfile('aes192', key, block);
}

export function decrypt(key, block) {
  return aesBlockProfile('aes192', key, block, true);
}

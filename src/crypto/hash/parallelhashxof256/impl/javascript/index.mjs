import { parallelhash } from '../../../../../internal/providers/sponge/javascript/keccak-profiles.mjs';

export function digest(message, blockSize, custom, length) {
  return parallelhash(136, true, message, blockSize, custom, length);
}

import { counterHmac } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(key, fixedInfo, length) {
  return counterHmac('sha3-256', key, fixedInfo, length);
}

import { counterHmac } from '../../../../../internal/providers/key-derivation/typescript/core.mts';

export function derive(key: Uint8Array, fixedInfo: Uint8Array, length: number) {
  return counterHmac('sha384', key, fixedInfo, length);
}

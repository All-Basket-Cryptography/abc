import { x963 } from '../../../../../internal/providers/key-derivation/typescript/core.mts';

export function derive(secret: Uint8Array, info: Uint8Array, length: number) {
  return x963('sha3-256', secret, info, length);
}

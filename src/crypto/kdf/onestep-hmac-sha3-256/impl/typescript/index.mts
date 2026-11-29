import { oneStepHmac } from '../../../../../internal/providers/key-derivation/typescript/core.mts';

export function derive(secret: Uint8Array, info: Uint8Array, salt: Uint8Array, length: number) {
  return oneStepHmac('sha3-256', secret, info, salt, length);
}

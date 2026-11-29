import { oneStep } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(secret, info, length) {
  return oneStep('sha3-256', secret, info, length);
}

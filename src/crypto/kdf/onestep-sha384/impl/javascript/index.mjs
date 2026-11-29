import { oneStep } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(secret, info, length) {
  return oneStep('sha384', secret, info, length);
}

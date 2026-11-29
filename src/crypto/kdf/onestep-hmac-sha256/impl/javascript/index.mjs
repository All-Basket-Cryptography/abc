import { oneStepHmac } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(secret, info, salt, length) {
  return oneStepHmac('sha256', secret, info, salt, length);
}

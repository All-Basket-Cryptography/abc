import { x963 } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(secret, info, length) {
  return x963('sha256', secret, info, length);
}

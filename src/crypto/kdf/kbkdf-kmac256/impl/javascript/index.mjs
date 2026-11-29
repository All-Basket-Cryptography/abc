import { kmacDerive } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(key, label, context, length) {
  return kmacDerive(136, 32, key, label, context, length);
}

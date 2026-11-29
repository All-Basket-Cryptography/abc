import { kmacDerive } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(key, label, context, length) {
  return kmacDerive(168, 16, key, label, context, length);
}

import { tlsExpandLabel } from '../../../../../internal/providers/key-derivation/javascript/core.mjs';

export function derive(secret, label, context, length) {
  return tlsExpandLabel('sha384', secret, label, context, length);
}

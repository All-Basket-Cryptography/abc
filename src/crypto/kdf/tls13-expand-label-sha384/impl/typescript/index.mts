import { tlsExpandLabel } from '../../../../../internal/providers/key-derivation/typescript/core.mts';

export function derive(secret: Uint8Array, label: Uint8Array, context: Uint8Array, length: number) {
  return tlsExpandLabel('sha384', secret, label, context, length);
}

import { kmacDerive } from '../../../../../internal/providers/key-derivation/typescript/core.mts';

export function derive(key: Uint8Array, label: Uint8Array, context: Uint8Array, length: number) {
  return kmacDerive(168, 16, key, label, context, length);
}

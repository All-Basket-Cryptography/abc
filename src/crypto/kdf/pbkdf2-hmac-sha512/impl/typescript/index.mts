import { pbkdf2 as pbkdf2Profile } from '../../../../../internal/providers/extended/typescript/core.mts';

export function derive(password: Uint8Array, salt: Uint8Array, iterations: number, length: number) {
  return pbkdf2Profile('pbkdf2-hmac-sha512', password, salt, iterations, length);
}

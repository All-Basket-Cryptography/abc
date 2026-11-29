import { pbkdf2 as pbkdf2Profile } from '../../../../../internal/providers/extended/javascript/core.mjs';

export function derive(password, salt, iterations, length) {
  return pbkdf2Profile('pbkdf2-hmac-sha384', password, salt, iterations, length);
}

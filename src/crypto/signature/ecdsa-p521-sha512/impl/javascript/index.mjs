import { verify as verifyProfile } from '../../../../../internal/providers/signature-verification/javascript/signature-verification.mjs';

export function verify(publicKey, message, signature) {
  return verifyProfile(18, publicKey, message, signature);
}

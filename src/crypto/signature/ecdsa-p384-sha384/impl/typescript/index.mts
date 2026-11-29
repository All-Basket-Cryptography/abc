import { verify as verifyProfile } from '../../../../../internal/providers/signature-verification/typescript/signature-verification.mts';

export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  return verifyProfile(16, publicKey, message, signature);
}

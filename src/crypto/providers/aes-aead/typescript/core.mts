import { createCipheriv, createDecipheriv } from 'node:crypto';
import { asUint8Array } from '../../../inputs/bytes.mts';

const TAG_BYTES = 16;
const NONCE_BYTES = 12;
const MAX_PROVIDER_LENGTH = 0x7fffffff;
// CCM treats a null input pointer as a length declaration even at length zero.
const EMPTY_PROVIDER_VIEW = new Uint8Array(1).subarray(0, 0);
const profiles = {
  'aes192-gcm': { cipher: 'aes-192-gcm', keyBytes: 24, max: MAX_PROVIDER_LENGTH - TAG_BYTES },
  'aes128-ccm': { cipher: 'aes-128-ccm', keyBytes: 16, max: 0xffffff },
  'aes192-ccm': { cipher: 'aes-192-ccm', keyBytes: 24, max: 0xffffff },
  'aes256-ccm': { cipher: 'aes-256-ccm', keyBytes: 32, max: 0xffffff },
} as const;
type Profile = keyof typeof profiles;

function prepare(profile: Profile, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, input: Uint8Array, opening: boolean) {
  if (!Object.hasOwn(profiles, profile)) throw new RangeError(`Unsupported AES AEAD profile ${profile}`);
  const { cipher, keyBytes, max } = profiles[profile];
  const keyView = asUint8Array(key);
  const iv = asUint8Array(nonce);
  const header = asUint8Array(aad);
  const data = asUint8Array(input);
  if (keyView.length !== keyBytes) throw new RangeError(`Expected a ${keyBytes}-byte key`);
  if (iv.length !== NONCE_BYTES) throw new RangeError('Expected a 12-byte nonce');
  if (header.length > MAX_PROVIDER_LENGTH || data.length > max + (opening ? TAG_BYTES : 0)) {
    throw new RangeError('AES AEAD input exceeds the profile limit');
  }
  return { cipher, keyView, iv, header, data };
}

export function seal(profile: Profile, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const { cipher, keyView, iv, header, data } = prepare(profile, key, nonce, aad, plaintext, false);
  const options = { authTagLength: TAG_BYTES };
  const transform = cipher === 'aes-192-gcm'
    ? createCipheriv(cipher, keyView, iv, options) : createCipheriv(cipher, keyView, iv, options);
  transform.setAAD(header, { plaintextLength: data.length });
  const body = transform.update(data.length === 0 ? EMPTY_PROVIDER_VIEW : data);
  return Buffer.concat([body, transform.final(), transform.getAuthTag()]);
}

function isAuthenticationFailure(error: unknown): boolean {
  // Node 24.12.0 uses this exact error at AEAD finalization.
  return error instanceof Error && error.message === 'Unsupported state or unable to authenticate data' &&
    !('code' in error) && !('opensslErrorStack' in error);
}

export function open(profile: Profile, key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, packet: Uint8Array): Uint8Array | null {
  const { cipher, keyView, iv, header, data } = prepare(profile, key, nonce, aad, packet, true);
  if (data.length < TAG_BYTES) return null;
  const length = data.length - TAG_BYTES;
  const options = { authTagLength: TAG_BYTES };
  const transform = cipher === 'aes-192-gcm'
    ? createDecipheriv(cipher, keyView, iv, options) : createDecipheriv(cipher, keyView, iv, options);
  transform.setAuthTag(data.subarray(length));
  transform.setAAD(header, { plaintextLength: length });
  let body: Buffer | undefined;
  let final: Buffer | undefined;
  try {
    body = transform.update(data.subarray(0, length));
    final = transform.final();
    return Buffer.concat([body, final]);
  } catch (error) {
    if (isAuthenticationFailure(error)) return null;
    throw error;
  } finally {
    body?.fill(0);
    final?.fill(0);
  }
}

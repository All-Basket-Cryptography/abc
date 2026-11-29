import { constants, createPublicKey, verify as verifySignature } from "node:crypto";

const profiles = [
  [256, "sha256", "pkcs1"], [256, "sha384", "pkcs1"], [256, "sha512", "pkcs1"],
  [256, "sha256", "pss"], [256, "sha384", "pss"], [256, "sha512", "pss"],
  [384, "sha256", "pkcs1"], [384, "sha384", "pkcs1"], [384, "sha512", "pkcs1"],
  [384, "sha256", "pss"], [384, "sha384", "pss"], [384, "sha512", "pss"],
  [512, "sha256", "pkcs1"], [512, "sha512", "pss"],
  [48, "sha256", "P-384"], [48, "sha384", "P-384"], [48, "sha512", "P-384"],
  [66, "sha512", "P-521"], [32, "sha256", "secp256k1"], [32, "sha384", "P-256"],
];

function base64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function rsaOptions(width, scheme, publicKey, signature) {
  if (
    publicKey.length !== width || signature.length !== width ||
    (publicKey[0] & 0x80) === 0 || (publicKey[width - 1] & 1) === 0
  ) return null;
  const key = createPublicKey({
    key: { kty: "RSA", n: base64url(publicKey), e: "AQAB" },
    format: "jwk",
  });
  return scheme === "pss"
    ? {
        key,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
      }
    : { key, padding: constants.RSA_PKCS1_PADDING };
}

function ecOptions(width, curve, publicKey, signature) {
  if (
    publicKey.length !== 1 + 2 * width || publicKey[0] !== 4 ||
    signature.length !== 2 * width
  ) return null;
  const x = base64url(publicKey.subarray(1, width + 1));
  const y = base64url(publicKey.subarray(width + 1));
  const key = createPublicKey({
    key: { kty: "EC", crv: curve, x, y },
    format: "jwk",
  });
  return { key, dsaEncoding: "ieee-p1363" };
}

export function verify(id, publicKey, message, signature) {
  if (
    !Number.isInteger(id) || id < 1 || id > profiles.length ||
    !(publicKey instanceof Uint8Array) || !(message instanceof Uint8Array) ||
    !(signature instanceof Uint8Array) || message.length > 0x7fffffff
  ) return false;

  const [width, digest, scheme] = profiles[id - 1];
  try {
    const options = id <= 14
      ? rsaOptions(width, scheme, publicKey, signature)
      : ecOptions(width, scheme, publicKey, signature);
    return options !== null && verifySignature(digest, message, options, signature);
  } catch {
    return false;
  }
}

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const entries = { javascript: 'index.mjs', typescript: 'index.mts' };
const families = {
  hash: 'hash', mac: 'mac', derive: 'kdf', encrypt: 'cipher', decrypt: 'cipher',
  seal: 'aead', open: 'aead',
};

const [language, file, selected] = process.argv.slice(2);
if (!Object.hasOwn(entries, language) || !file) {
  throw new Error('Usage: check-ecmascript.mjs <javascript|typescript> <vectors> [profile]');
}

function load(family, profile) {
  assert.match(profile, /^[a-z0-9-]+$/, 'Invalid profile');
  const entry = `../../../crypto/${family}/${profile}/impl/${language}/${entries[language]}`;
  return import(new URL(entry, import.meta.url));
}

async function evaluate(profile, operation, key, input, salt, info, nonce, aad, rounds, length) {
  assert(Object.hasOwn(families, operation), `Unsupported operation ${operation}`);
  const algorithm = await load(families[operation], profile);
  switch (operation) {
    case 'hash': return profile === 'shake128' ? algorithm.digest(input, length) : algorithm.digest(input);
    case 'mac': return algorithm.authenticate(key, input);
    case 'derive':
      return profile.startsWith('hkdf-') ?
        algorithm.derive(key, salt, info, length) : algorithm.derive(key, salt, rounds, length);
    case 'encrypt':
    case 'decrypt': return algorithm[operation](key, input);
    case 'seal':
    case 'open': return algorithm[operation](key, nonce, aad, input);
  }
}

let count = 0;
for (const line of (await readFile(file, 'ascii')).split(/\r?\n/)) {
  if (!line || line.startsWith('#')) continue;
  const [profile, operation, ...fields] = line.split('|');
  if (selected && profile !== selected) continue;
  assert.equal(fields.length, 9, 'Invalid vector row');
  const inputs = fields.slice(0, 6).map((hex) => Buffer.from(hex, 'hex'));
  const [rounds, length] = fields.slice(6, 8).map(Number);
  const output = await evaluate(profile, operation, ...inputs, rounds, length);
  const actual = output === null ? '!' : Buffer.from(output).toString('hex');
  assert.equal(actual, fields[8], `${profile}/${operation} vector ${count + 1}`);
  count += 1;
}
assert(count > 0, 'No vectors selected');

const data = Uint8Array.of(0xff, 0x61, 0x62, 0x63, 0xff);
const sha224 = await load('hash', 'sha224');
const shake128 = await load('hash', 'shake128');
const hkdfSha384 = await load('kdf', 'hkdf-sha384');
const pbkdf2Sha512 = await load('kdf', 'pbkdf2-hmac-sha512');
const aes192 = await load('cipher', 'aes192');
const aes128Gcm = await load('aead', 'aes128-gcm');
assert.deepEqual(sha224.digest(data.subarray(1, 4)), sha224.digest(Uint8Array.of(97, 98, 99)));
assert.throws(() => sha224.digest(new Uint8Array(new SharedArrayBuffer(3))), TypeError);
const detached = new Uint8Array(3);
structuredClone(detached.buffer, { transfer: [detached.buffer] });
assert.throws(() => sha224.digest(detached), TypeError);
assert.throws(() => shake128.digest(data, -1), RangeError);
assert.throws(() => hkdfSha384.derive(data, data, data, 255 * 48 + 1), RangeError);
assert.throws(() => pbkdf2Sha512.derive(data, data, 0, 3), RangeError);
assert.throws(() => aes192.encrypt(new Uint8Array(24), data), RangeError);
assert.equal(aes128Gcm.open(new Uint8Array(16), new Uint8Array(12), data, data), null);
console.log(`passed ${count} vectors and 8 API checks; Node ${process.version}; OpenSSL ${process.versions.openssl}`);

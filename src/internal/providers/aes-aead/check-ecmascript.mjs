import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const entries = { javascript: 'index.mjs', typescript: 'index.mts' };
const [language, vectors] = process.argv.slice(2);
if (!Object.hasOwn(entries, language) || !vectors) throw new Error('Supply javascript|typescript and a fixture');

function load(profile) {
  assert.match(profile, /^[a-z0-9-]+$/, 'Invalid AEAD profile');
  const entry = `../../../crypto/aead/${profile}/impl/${language}/${entries[language]}`;
  return import(new URL(entry, import.meta.url));
}

let passed = 0;
for (const line of (await readFile(vectors, 'ascii')).split(/\r?\n/)) {
  if (!line || line.startsWith('#')) continue;
  const [profile, operation, ...fields] = line.split('|');
  assert.equal(fields.length, 5);
  assert.ok(operation === 'seal' || operation === 'open');
  const algorithm = await load(profile);
  const actual = algorithm[operation](...fields.slice(0, 4).map(x => Buffer.from(x, 'hex')));
  assert.equal(actual === null ? '!' : Buffer.from(actual).toString('hex'), fields[4], `${profile} ${operation} row ${passed + 1}`);
  passed++;
}
assert(passed > 0, 'No vectors selected');

const key = new Uint8Array(16);
const nonce = new Uint8Array(12);
const data = Uint8Array.of(255, 1, 2, 3, 255);
const header = Uint8Array.of(4, 5);
const aes128Ccm = await load('aes128-ccm');
const aes192Gcm = await load('aes192-gcm');
const packet = aes128Ccm.seal(key, nonce, header, data.subarray(1, 4));
assert.deepEqual(Buffer.from(aes128Ccm.open(key, nonce, header, packet)), Buffer.of(1, 2, 3));
assert.equal(aes128Ccm.open(key, nonce, header, packet.subarray(0, 15)), null);
assert.throws(() => aes128Ccm.seal(key, nonce.subarray(1), header, data), RangeError);
assert.throws(() => aes192Gcm.seal(key, nonce, header, data), RangeError);
assert.throws(() => aes128Ccm.seal(key, nonce, header, new Uint8Array(new SharedArrayBuffer(3))), TypeError);
const detached = Uint8Array.of(4);
structuredClone(detached.buffer, { transfer: [detached.buffer] });
assert.throws(() => aes128Ccm.seal(key, nonce, header, detached), TypeError);
assert.throws(() => aes128Ccm.seal(key, nonce, header, new Uint8Array(0x1000000)), RangeError);

console.log(`passed ${passed} vectors and 7 API checks; Node ${process.version}, OpenSSL ${process.versions.openssl}`);

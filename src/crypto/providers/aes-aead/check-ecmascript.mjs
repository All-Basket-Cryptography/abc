import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const modules = {
  javascript: () => import('./javascript/core.mjs'),
  typescript: () => import('./typescript/core.mts'),
};
const [language, vectors] = process.argv.slice(2);
if (!Object.hasOwn(modules, language) || !vectors) throw new Error('Supply javascript|typescript and a fixture');
const { seal, open } = await modules[language]();

let passed = 0;
for (const line of (await readFile(vectors, 'ascii')).split(/\r?\n/)) {
  if (!line || line.startsWith('#')) continue;
  const [profile, operation, ...fields] = line.split('|');
  assert.equal(fields.length, 5);
  assert.ok(operation === 'seal' || operation === 'open');
  const actual = (operation === 'seal' ? seal : open)(profile, ...fields.slice(0, 4).map(x => Buffer.from(x, 'hex')));
  assert.equal(actual === null ? '!' : Buffer.from(actual).toString('hex'), fields[4], `${profile} ${operation} row ${passed + 1}`);
  passed++;
}
assert(passed > 0, 'No vectors selected');

const key = new Uint8Array(16);
const nonce = new Uint8Array(12);
const data = Uint8Array.of(255, 1, 2, 3, 255);
const header = Uint8Array.of(4, 5);
const packet = seal('aes128-ccm', key, nonce, header, data.subarray(1, 4));
assert.deepEqual(Buffer.from(open('aes128-ccm', key, nonce, header, packet)), Buffer.of(1, 2, 3));
assert.equal(open('aes128-ccm', key, nonce, header, packet.subarray(0, 15)), null);
assert.throws(() => seal('aes128-ccm', key, nonce.subarray(1), header, data), RangeError);
assert.throws(() => seal('aes192-gcm', key, nonce, header, data), RangeError);
assert.throws(() => seal('aes128-ccm', key, nonce, header, new Uint8Array(new SharedArrayBuffer(3))), TypeError);
const detached = Uint8Array.of(4);
structuredClone(detached.buffer, { transfer: [detached.buffer] });
assert.throws(() => seal('aes128-ccm', key, nonce, header, detached), TypeError);
assert.throws(() => seal('aes128-ccm', key, nonce, header, new Uint8Array(0x1000000)), RangeError);

console.log(`passed ${passed} vectors and 7 API checks; Node ${process.version}, OpenSSL ${process.versions.openssl}`);

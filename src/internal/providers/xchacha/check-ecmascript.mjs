import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const [language, fixture] = process.argv.slice(2);
assert.ok(fixture && (language === 'javascript' || language === 'typescript'));
const entry = language === 'javascript' ? 'index.mjs' : 'index.mts';
const root = new URL('../../../crypto/', import.meta.url);
const { xor } = await import(new URL(`cipher/xchacha20/impl/${language}/${entry}`, root));
const { seal, open } = await import(new URL(`aead/xchacha20-poly1305/impl/${language}/${entry}`, root));

const hex = (value) => {
  assert.match(value, /^(?:[0-9a-f]{2})*$/);
  return Buffer.from(value, 'hex');
};
let count = 0;
for (const line of (await readFile(fixture, 'ascii')).split(/\r?\n/)) {
  if (!line || line.startsWith('#')) continue;
  const fields = line.split('|');
  assert.equal(fields.length, 8);
  const [profile, operation, key, nonce, counter, aad, input, expected] = fields;
  const [secret, iv, header, data] = [key, nonce, aad, input].map(hex);
  if (profile === 'xchacha20') {
    assert.equal(operation, 'xor');
    assert.equal(aad, '');
    assert.match(counter, /^\d+$/);
    if (expected === '!') assert.throws(() => xor(secret, iv, Number(counter), data), RangeError);
    else assert.deepEqual(xor(secret, iv, Number(counter), data), hex(expected), `row ${count + 1}`);
  } else {
    assert.equal(profile, 'xchacha20-poly1305');
    assert.equal(counter, '');
    assert.ok(operation === 'seal' || operation === 'open');
    const actual = (operation === 'seal' ? seal : open)(secret, iv, header, data);
    assert.deepEqual(actual, expected === '!' ? null : hex(expected), `row ${count + 1}`);
  }
  count++;
}
assert(count > 0, 'No vectors selected');

const secret = new Uint8Array(34).subarray(1, 33);
const nonce = new Uint8Array(26).subarray(1, 25);
const bytes = Uint8Array.of(99, 1, 2, 3, 99).subarray(1, 4);
const packet = seal(secret, nonce, bytes, bytes);
assert.deepEqual(open(secret, nonce, bytes, packet), Buffer.from(bytes));
assert.throws(() => xor(secret, nonce, -1, bytes), RangeError);
assert.throws(() => xor(secret, nonce, 2 ** 32, bytes), RangeError);
assert.throws(() => xor(secret, nonce, 1.5, bytes), RangeError);
assert.throws(() => seal(secret, nonce.subarray(1), bytes, bytes), RangeError);
assert.throws(() => open(secret.subarray(1), nonce, bytes, packet), RangeError);
assert.throws(() => seal(secret, nonce, bytes, new Uint8Array(new SharedArrayBuffer(3))), TypeError);
const detached = Uint8Array.of(4);
structuredClone(detached.buffer, { transfer: [detached.buffer] });
assert.throws(() => xor(secret, nonce, 0, detached), TypeError);
console.log(`passed ${count} vectors and 8 API checks; Node ${process.version}, OpenSSL ${process.versions.openssl}`);

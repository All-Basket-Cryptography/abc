import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const engines = {
  javascript: () => import('./javascript/core.mjs'),
  typescript: () => import('./typescript/core.mts'),
};

const [language, file, selected] = process.argv.slice(2);
if (!Object.hasOwn(engines, language) || !file) {
  throw new Error('Usage: check-ecmascript.mjs <javascript|typescript> <vectors> [profile]');
}
const core = await engines[language]();

function evaluate(profile, operation, key, input, salt, info, nonce, aad, rounds, length) {
  switch (operation) {
    case 'hash': return core.digest(profile, input, profile === 'shake128' ? length : undefined);
    case 'mac': return core.authenticate(profile, key, input);
    case 'derive':
      return profile.startsWith('hkdf-') ?
        core.hkdf(profile, key, salt, info, length) : core.pbkdf2(profile, key, salt, rounds, length);
    case 'encrypt': return core.aesBlock(profile, key, input);
    case 'decrypt': return core.aesBlock(profile, key, input, true);
    case 'seal':
      assert.equal(profile, 'aes128-gcm');
      return core.seal(key, nonce, aad, input);
    case 'open':
      assert.equal(profile, 'aes128-gcm');
      return core.openAuthenticated(key, nonce, aad, input);
    default: throw new Error(`Unsupported operation ${operation}`);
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
  const output = evaluate(profile, operation, ...inputs, rounds, length);
  const actual = output === null ? '!' : Buffer.from(output).toString('hex');
  assert.equal(actual, fields[8], `${profile}/${operation} vector ${count + 1}`);
  count += 1;
}
assert(count > 0, 'No vectors selected');

const data = Uint8Array.of(0xff, 0x61, 0x62, 0x63, 0xff);
assert.deepEqual(core.digest('sha224', data.subarray(1, 4)), core.digest('sha224', Uint8Array.of(97, 98, 99)));
assert.throws(() => core.digest('sha224', new Uint8Array(new SharedArrayBuffer(3))), TypeError);
const detached = new Uint8Array(3);
structuredClone(detached.buffer, { transfer: [detached.buffer] });
assert.throws(() => core.digest('sha224', detached), TypeError);
assert.throws(() => core.digest('shake128', data, -1), RangeError);
assert.throws(() => core.hkdf('hkdf-sha384', data, data, data, 255 * 48 + 1), RangeError);
assert.throws(() => core.pbkdf2('pbkdf2-hmac-sha512', data, data, 0, 3), RangeError);
assert.throws(() => core.aesBlock('aes192', new Uint8Array(24), data), RangeError);
assert.equal(core.openAuthenticated(new Uint8Array(16), new Uint8Array(12), data, data), null);
console.log(`passed ${count} vectors and 8 API checks; Node ${process.version}; OpenSSL ${process.versions.openssl}`);

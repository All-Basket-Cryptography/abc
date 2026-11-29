import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const filenames = { javascript: 'index.mjs', typescript: 'index.mts' };
const digests = ['sha256', 'sha384', 'sha512', 'sha3-256'];
const families = ['kbkdf-ctr-hmac', 'onestep', 'onestep-hmac', 'x963kdf'];
const profiles = [
  ...families.flatMap(family => digests.map(digest => `${family}-${digest}`)),
  'tls13-expand-label-sha256', 'tls13-expand-label-sha384', 'kbkdf-kmac128', 'kbkdf-kmac256',
];
const [language, fixture, mode] = process.argv.slice(2);
if (!Object.hasOwn(filenames, language) || !fixture || (mode && mode !== '--bench')) {
  throw new Error('Usage: check-ecmascript.mjs <javascript|typescript> <vectors> [--bench]');
}

async function load(profile) {
  const entry = `../../../crypto/kdf/${profile}/impl/${language}/${filenames[language]}`;
  return (await import(new URL(entry, import.meta.url))).derive;
}

function argumentsFor(profile, secret, info, salt, label, length) {
  if (profile.startsWith('onestep-hmac-')) return [secret, info, salt, length];
  if (profile.startsWith('tls13-') || profile.startsWith('kbkdf-kmac')) {
    return [secret, label, info, length];
  }
  return [secret, info, length];
}

const apis = new Map(await Promise.all(profiles.map(async profile => [profile, await load(profile)])));

if (mode === '--bench') {
  const cases = [[32, 2048], [64, 1024], [1024, 128]];
  const info = Buffer.from('ABC benchmark context');
  const salt = Buffer.alloc(32, 0xa5);
  const label = Buffer.from('ABC benchmark');
  console.log('profile,size,repetitions,elapsed_ns');
  for (const [profile, derive] of apis) {
    const secret = Uint8Array.from(
      { length: profile === 'tls13-expand-label-sha384' ? 48 : 32 }, (_, index) => index,
    );
    for (const [length, repetitions] of cases) {
      const inputs = argumentsFor(profile, secret, info, salt, label, length);
      for (let i = 0; i < 16; i += 1) derive(...inputs);
      let output;
      const start = process.hrtime.bigint();
      for (let i = 0; i < repetitions; i += 1) output = derive(...inputs);
      const elapsed = process.hrtime.bigint() - start;
      assert.equal(output.length, length);
      console.log(`${profile},${length},${repetitions},${elapsed}`);
    }
  }
} else {
  const seen = new Set();
  let passed = 0;
  let rejected = 0;
  for (const line of (await readFile(fixture, 'ascii')).split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [profile, secret, info, salt, label, length, expected] = line.split('|');
    const derive = apis.get(profile);
    assert(derive, `Unknown KDF profile ${profile}`);
    const bytes = [secret, info, salt, label].map(value => Buffer.from(value, 'hex'));
    const inputs = argumentsFor(profile, ...bytes, Number(length));
    const description = `${profile} vector ${passed + rejected + 1}`;
    if (expected === '!') {
      assert.throws(() => derive(...inputs), RangeError, description);
      rejected += 1;
    } else {
      assert.deepEqual(Buffer.from(derive(...inputs)), Buffer.from(expected, 'hex'), description);
      passed += 1;
      seen.add(profile);
    }
  }
  assert.equal(seen.size, profiles.length, 'Expected a positive vector for every profile');
  console.log(`passed ${passed} vectors and ${rejected} rejection cases across ${seen.size} profiles; Node ${process.version}; OpenSSL ${process.versions.openssl}`);
}

import assert from 'node:assert/strict';
import { createCipheriv } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const profiles = [
  'aes128-cbc', 'aes192-cbc', 'aes256-cbc',
  'aes128-ctr', 'aes192-ctr', 'aes256-ctr',
  'aes128-cmac', 'aes192-cmac', 'aes256-cmac',
  'aes128-siv', 'aes192-siv', 'aes256-siv',
  'aes128-kw', 'aes192-kw', 'aes256-kw',
  'aes128-kwp', 'aes192-kwp', 'aes256-kwp',
  'aes128-xts', 'aes256-xts',
];

function parseHex(hex) {
  const bytes = Buffer.from(hex, 'hex');
  assert.equal(2 * bytes.length, hex.length, 'Invalid corpus hex');
  return new Uint8Array(bytes);
}

function altered(data) {
  if (!data.length) return Uint8Array.of(1);
  const copy = data.slice();
  copy[0] ^= 1;
  return copy;
}

function window(bytes) {
  const backing = new Uint8Array(bytes.length + 4).fill(0xff);
  backing.set(bytes, 2);
  return backing.subarray(2, 2 + bytes.length);
}

function rejectMalformedPadding(sdk, key, context) {
  // The one-block KWP form encrypts AIV || padded key with AES directly.
  for (const [length, nonzeroPad] of [[0, 0], [9, 0], [1, 1]]) {
    const malformed = Uint8Array.of(0xa6, 0x59, 0x59, 0xa6, 0, 0, 0, length,
      0x42, 0, 0, 0, 0, 0, 0, nonzeroPad);
    const cipher = createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
    cipher.setAutoPadding(false);
    const wire = cipher.update(malformed);
    cipher.final();
    assert.throws(() => sdk.open(key, context, wire), Error);
  }
}

function verify(profile, sdk, key, context, plaintext, expected) {
  const named = (detail) => `${profile}: ${detail}`;
  const [viewKey, viewContext, viewPlaintext, viewExpected] = [key, context, plaintext, expected].map(window);
  if (profile.endsWith('-cmac')) {
    assert.deepEqual(sdk.authenticate(viewKey, viewPlaintext), expected, named('CMAC tag'));
    assert.throws(() => sdk.authenticate(key.subarray(1), plaintext), RangeError);
  } else {
    const output = sdk.seal(viewKey, viewContext, viewPlaintext);
    assert.deepEqual(output, expected, named('seal'));
    assert.deepEqual(sdk.open(viewKey, viewContext, viewExpected), plaintext, named('open'));
    assert.notEqual(output.buffer, viewPlaintext.buffer, named('fresh output'));
    assert.throws(() => sdk.seal(key.subarray(1), context, plaintext), RangeError);
  }
  for (const [actual, original] of [[viewKey, key], [viewContext, context],
    [viewPlaintext, plaintext], [viewExpected, expected]]) {
    assert.deepEqual(actual, original, named('input preservation'));
  }

  if (profile.endsWith('-siv')) {
    assert.throws(() => sdk.open(key, altered(context), expected), Error);
    assert.throws(() => sdk.open(key, context, altered(expected)), Error);
    assert.throws(() => sdk.open(key, context, expected.subarray(0, 15)), RangeError);
    if (expected.length > 16) {
      const corrupted = expected.slice();
      corrupted[16] ^= 1;
      assert.throws(() => sdk.open(key, context, corrupted), Error);
    }
  } else if (profile.endsWith('-kw') || profile.endsWith('-kwp')) {
    assert.throws(() => sdk.open(key, context, altered(expected)), Error);
    assert.throws(() => sdk.open(key, context, expected.subarray(1)), RangeError);
    assert.throws(() => sdk.seal(key, context, new Uint8Array()), RangeError);
    if (profile.endsWith('-kwp')) rejectMalformedPadding(sdk, key, context);
  } else if (profile.endsWith('-ctr')) {
    const counter = new Uint8Array(16).fill(0xff);
    const lastBlock = new Uint8Array(16);
    assert.deepEqual(sdk.open(key, counter, sdk.seal(key, counter, lastBlock)), lastBlock);
    assert.throws(() => sdk.seal(key, counter, new Uint8Array(17)), RangeError);
    assert.throws(() => sdk.open(key, counter, new Uint8Array(17)), RangeError);
  } else if (profile.endsWith('-cbc')) {
    assert.throws(() => sdk.seal(key, context, new Uint8Array()), RangeError);
    assert.throws(() => sdk.seal(key, context, new Uint8Array(15)), RangeError);
    assert.throws(() => sdk.open(key, context, new Uint8Array(17)), RangeError);
  } else if (profile.endsWith('-xts')) {
    const repeatedKey = new Uint8Array(key.length);
    assert.throws(() => sdk.seal(repeatedKey, context, plaintext), RangeError);
    assert.throws(() => sdk.open(repeatedKey, context, expected), RangeError);
    assert.throws(() => sdk.seal(key, context, new Uint8Array(15)), RangeError);
  }
}

function benchmark(profile, sdk, key) {
  const context = profile.endsWith('-siv') ? new TextEncoder().encode('ABC benchmark context')
    : /-(cbc|ctr|xts)$/.test(profile) ? new Uint8Array(16) : new Uint8Array();
  for (const size of [16, 256, 4_096]) {
    const input = Uint8Array.from({ length: size }, (_, index) => (index * 29 + 7) & 255);
    const operation = profile.endsWith('-cmac')
      ? () => sdk.authenticate(key, input) : () => sdk.seal(key, context, input);
    const repeats = Math.max(16, Math.min(1_000, Math.floor(65_536 / size)));
    for (let iteration = 0; iteration < 8; iteration++) operation();
    const start = process.hrtime.bigint();
    for (let iteration = 0; iteration < repeats; iteration++) operation();
    console.log(`${profile},${size},${repeats},${process.hrtime.bigint() - start}`);
  }
}

export async function check(language, args) {
  const [corpus, option, ...extra] = args;
  if (!corpus || (option && option !== '--bench') || extra.length) {
    throw new Error('Usage: check corpus.txt [--bench]');
  }
  const bench = option === '--bench';
  if (bench) console.log('profile,payload_bytes,repetitions,elapsed_ns');
  const compiled = new Map();
  let count = 0;
  for (const raw of readFileSync(corpus, 'utf8').split(/\r?\n/)) {
    const row = raw.trim();
    if (!row || row.startsWith('#')) continue;
    const fields = row.split('|');
    assert.equal(fields.length, 5, 'Expected one ID and four byte arrays');
    const profile = profiles[Number(fields[0]) - 1];
    assert.ok(profile, 'Unrecognized profile ID');
    const [key, context, plaintext, expected] = fields.slice(1).map(parseHex);
    const first = !compiled.has(profile);
    if (first) {
      const family = profile.endsWith('-cmac') ? 'mac' : profile.endsWith('-siv') ? 'aead' : 'cipher';
      const filename = language === 'typescript' ? 'index.mts' : 'index.mjs';
      const file = new URL(`../../../../crypto/${family}/${profile}/impl/${language}/${filename}`, import.meta.url);
      compiled.set(profile, await import(file));
    }
    const sdk = compiled.get(profile);
    verify(profile, sdk, key, context, plaintext, expected);
    if (bench && first) benchmark(profile, sdk, key);
    count++;
  }
  assert.equal(compiled.size, profiles.length, 'Exercise every public AES mode');
  if (!bench) console.log(`${language}: ${count} AES mode vectors across ${compiled.size} profiles passed`);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  await check('javascript', process.argv.slice(2));
}

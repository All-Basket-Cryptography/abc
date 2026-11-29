import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const profiles = [
  'sha1', 'sm3', 'ripemd160', 'keccak-256',
  'hmac-sha1', 'hmac-sm3', 'hmac-ripemd160', 'hmac-sha224',
  'hmac-sha512-224', 'hmac-sha512-256', 'hmac-sha3-224', 'hmac-sha3-384',
  'hotp-sha1', 'totp-sha1', 'totp-sha256', 'totp-sha512',
  'pbkdf2-hmac-sha1', 'hkdf-sha3-256', 'hkdf-sha3-512', 'hkdf-sm3',
];

function location(index, language) {
  const family = index < 4 ? 'hash' : index < 12 ? 'mac' : index < 16 ? 'otp' : 'kdf';
  const file = language === 'typescript' ? 'index.mts' : 'index.mjs';
  return pathToFileURL(resolve('src/crypto', family, profiles[index], 'impl', language, file)).href;
}

function decode(hex) {
  const value = Buffer.from(hex, 'hex');
  assert.equal(value.length * 2, hex.length, 'Invalid corpus hex');
  return Uint8Array.from(value);
}

function view(bytes) {
  const buffer = new Uint8Array(bytes.length + 6).fill(0xfe);
  buffer.set(bytes, 3);
  return buffer.subarray(3, 3 + bytes.length);
}

function publicCall(index, sdk, key, message, context, factor, size) {
  if (index < 4) return sdk.digest(message);
  if (index < 12) return sdk.authenticate(key, message);
  if (index < 16) return sdk.generate(key, factor, size);
  if (index === 16) return sdk.derive(key, message, Number(factor), size);
  return sdk.derive(key, message, context, size);
}

function boundaryChecks(index, sdk) {
  const empty = new Uint8Array();
  const key = Uint8Array.from({ length: 20 }, (_, i) => i);
  if (index >= 12 && index < 16) {
    const generate = sdk.generate;
    assert.throws(() => generate(key.subarray(0, 15), 0n, 6), RangeError);
    for (const factor of [-1n, 1n << 64n]) assert.throws(() => generate(key, factor, 6), RangeError);
    for (const digits of [5, 9, 6.5]) assert.throws(() => generate(key, 0n, digits), RangeError);
    if (index >= 13) {
      assert.deepEqual(generate(key, 30n, 8), generate(key, 59n, 8), 'TOTP Unix-time window');
    }
  } else if (index === 16) {
    for (const rounds of [0, -1, 0.5, 2 ** 31]) assert.throws(() => sdk.derive(key, empty, rounds, 16), RangeError);
    for (const size of [0, -1, 2 ** 31]) assert.throws(() => sdk.derive(key, empty, 1, size), RangeError);
  } else if (index >= 17) {
    const maximum = (index === 18 ? 64 : 32) * 255;
    for (const size of [-1, maximum + 1]) assert.throws(() => sdk.derive(key, empty, empty, size), RangeError);
  }
}

function synthetic(length, bias = 0) {
  return Uint8Array.from({ length }, (_, i) => (i * 29 + 7 + bias) & 255);
}

function benchmark(sdks) {
  const key = synthetic(32, 5);
  const salt = synthetic(16, 6);
  const context = synthetic(16, 7);
  console.log('profile,workload_size,repetitions,elapsed_ns');
  for (const [index, sdk] of sdks.entries()) {
    const sizes = index < 12 ? [16, 256, 4096] : index < 16 ? [6, 7, 8] : [16, 32, 64];
    for (const size of sizes) {
      const input = index < 12 ? synthetic(size) : salt;
      const factor = index === 16 ? 1000n : index >= 12 && index < 16 ? 1700000000n : 0n;
      const repeats = index === 16 ? 24 : index < 12 ? Math.max(16, Math.min(1000, 65536 / size)) : 400;
      const call = () => publicCall(index, sdk, key, input, context, factor, size);
      for (let i = 0; i < 8; i++) call();
      const start = process.hrtime.bigint();
      for (let i = 0; i < repeats; i++) call();
      console.log(`${profiles[index]},${size},${repeats},${process.hrtime.bigint() - start}`);
    }
  }
}

export async function check(language, args) {
  const [corpus, option] = args;
  if (!corpus || (option !== undefined && option !== '--bench') || args.length > 2) {
    throw new Error('Usage: node check.mjs <corpus> [--bench]');
  }
  const sdks = await Promise.all(profiles.map((_, index) => import(location(index, language))));
  if (option === '--bench') {
    benchmark(sdks);
    return;
  }
  const counts = Array.from(profiles, () => 0);
  for (const line of readFileSync(corpus, 'ascii').split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    const [id, key, input, context, factor, size, expected] = line.split('|');
    const index = Number(id) - 1;
    const data = [key, input, context].map(decode);
    const views = data.map(view);
    const result = publicCall(index, sdks[index], ...views, BigInt(factor), Number(size));
    assert.deepEqual(result, decode(expected), `${profiles[index]} vector`);
    for (const [i, input] of views.entries()) {
      assert.deepEqual(input, data[i], `${profiles[index]} preserved caller bytes`);
      assert.notEqual(result.buffer, input.buffer, `${profiles[index]} owns output`);
    }
    counts[index]++;
  }
  for (const [index, sdk] of sdks.entries()) {
    assert.ok(counts[index], `No vectors for ${profiles[index]}`);
    boundaryChecks(index, sdk);
  }
  console.log(`${language}: ${counts.reduce((a, b) => a + b)} shared vectors across ${profiles.length} profiles; boundary checks passed`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await check('javascript', process.argv.slice(2));
}

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { cpus, release } from 'node:os';
import { fileURLToPath } from 'node:url';
import * as javascript from '../../src/internal/providers/extended/javascript/core.mjs';
import * as typescript from '../../src/internal/providers/extended/typescript/core.mts';

const extended = new URL('../../src/internal/providers/extended/', import.meta.url);
const vectors = new URL('vectors.txt', extended);
const checker = fileURLToPath(new URL('check-ecmascript.mjs', extended));
const checks = Object.fromEntries(['javascript', 'typescript'].map(language => [
  language,
  execFileSync(process.execPath, [checker, language, fileURLToPath(vectors)], { encoding: 'utf8' }).trim(),
]));

const message = Buffer.from(Array.from({ length: 1024 }, (_, index) => index * 137 ^ index >>> 5));
const key = Buffer.from(Array.from({ length: 32 }, (_, index) => index + 1));
const nonce = Buffer.from('000000000000000000000001', 'hex');
const salt = Buffer.from('public benchmark salt');
const aad = Buffer.from('ABC public timing fixture');
const block = message.subarray(0, 16);
const workloads = [];

function add(profile, operation, inputSizes, invoke, direct, batch = 1024) {
  workloads.push({ profile, operation, inputSizes, batch, implementations: [
    ['javascript', () => invoke(javascript)],
    ['typescript', () => invoke(typescript)],
    ['nodeOpenSSL', direct],
  ] });
}

const digests = [
  ['sha224', 'sha224', 28], ['sha384', 'sha384', 48], ['sha512-224', 'sha512-224', 28],
  ['sha512-256', 'sha512-256', 32], ['sha3-224', 'sha3-224', 28], ['sha3-384', 'sha3-384', 48],
  ['sha3-512', 'sha3-512', 64], ['shake128', 'shake128', 64], ['blake2s', 'blake2s256', 32],
];
for (const [profile, provider, outputBytes] of digests) {
  const xof = profile === 'shake128';
  add(profile, 'digest', { inputBytes: message.length, outputBytes },
    core => core.digest(profile, message, xof ? outputBytes : undefined),
    () => crypto.createHash(provider, xof ? { outputLength: outputBytes } : undefined).update(message).digest());
}

for (const [name, outputBytes] of [['sha384', 48], ['sha512', 64], ['sha3-256', 32], ['sha3-512', 64]]) {
  const profile = `hmac-${name}`;
  add(profile, 'authenticate', { keyBytes: key.length, inputBytes: message.length, outputBytes },
    core => core.authenticate(profile, key, message),
    () => crypto.createHmac(name, key).update(message).digest());
}

for (const name of ['sha384', 'sha512']) {
  const hkdf = `hkdf-${name}`;
  const pbkdf2 = `pbkdf2-hmac-${name}`;
  add(hkdf, 'derive', { ikmBytes: key.length, saltBytes: salt.length, infoBytes: aad.length, outputBytes: 96 },
    core => core.hkdf(hkdf, key, salt, aad, 96),
    () => Buffer.from(crypto.hkdfSync(name, key, salt, aad, 96)));
  add(pbkdf2, 'derive', { passwordBytes: key.length, saltBytes: salt.length, iterations: 1024, outputBytes: 32 },
    core => core.pbkdf2(pbkdf2, key, salt, 1024, 32),
    () => crypto.pbkdf2Sync(key, salt, 1024, 32, name), 24);
}

function finish(context, input) {
  return Buffer.concat([context.update(input), context.final()]);
}

for (const keyBytes of [16, 24]) {
  const profile = `aes${8 * keyBytes}`;
  const algorithm = `aes-${8 * keyBytes}-ecb`;
  const aesKey = key.subarray(0, keyBytes);
  const enc = input => finish(crypto.createCipheriv(algorithm, aesKey, null).setAutoPadding(false), input);
  const dec = input => finish(crypto.createDecipheriv(algorithm, aesKey, null).setAutoPadding(false), input);
  const encrypted = enc(block);
  const sizes = { keyBytes, inputBytes: 16, outputBytes: 16 };
  add(profile, 'encrypt', sizes, core => core.aesBlock(profile, aesKey, block), () => enc(block));
  add(profile, 'decrypt', sizes, core => core.aesBlock(profile, aesKey, encrypted, true), () => dec(encrypted));
}

const gcmKey = key.subarray(0, 16);
function seal() {
  const cipher = crypto.createCipheriv('aes-128-gcm', gcmKey, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = finish(cipher, message);
  return Buffer.concat([ciphertext, cipher.getAuthTag()]);
}

const packet = seal();
function open() {
  const decipher = crypto.createDecipheriv('aes-128-gcm', gcmKey, nonce, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(packet.subarray(-16));
  return finish(decipher, packet.subarray(0, -16));
}
const gcmSizes = { keyBytes: gcmKey.length, nonceBytes: nonce.length, aadBytes: aad.length, tagBytes: 16 };
add('aes128-gcm', 'seal', { ...gcmSizes, inputBytes: message.length, outputBytes: packet.length },
  core => core.seal(gcmKey, nonce, aad, message), seal);
add('aes128-gcm', 'open', { ...gcmSizes, inputBytes: packet.length, outputBytes: message.length },
  core => core.openAuthenticated(gcmKey, nonce, aad, packet), open);

const sourceDigests = {};
for (const file of [
  'vectors.txt', 'check-ecmascript.mjs', 'javascript/core.mjs', 'typescript/core.mts',
  '../../inputs/bytes.mjs', '../../inputs/bytes.mts',
]) {
  sourceDigests[file] = crypto.createHash('sha256').update(readFileSync(new URL(file, extended))).digest('hex');
}

let checksum = 0;
const sampleCount = 9;
const warmupBatches = 2;
function sample(operation, count) {
  const start = process.hrtime.bigint();
  for (let index = 0; index < count; index++) {
    checksum = (Math.imul(checksum, 16777619) ^ operation()[0]) >>> 0;
  }
  return Number(process.hrtime.bigint() - start) / count / 1000;
}

function verify({ profile, operation, inputSizes, implementations }) {
  const expected = implementations.at(-1)[1]();
  assert.equal(expected.length, inputSizes.outputBytes, `${profile}/${operation} output width`);
  for (const [name, invoke] of implementations.slice(0, -1)) {
    assert.deepEqual(Buffer.from(invoke()), expected, `${profile}/${operation} ${name}`);
  }
}

function measure({ profile, operation, inputSizes, batch, implementations }) {
  for (const [, invoke] of implementations) {
    for (let warmup = 0; warmup < warmupBatches; warmup++) sample(invoke, batch);
  }
  const observations = new Map(implementations.map(([name]) => [name, []]));
  for (let trial = 0; trial < sampleCount; trial++) {
    const offset = trial % implementations.length;
    for (const [name, invoke] of [...implementations.slice(offset), ...implementations.slice(0, offset)]) {
      observations.get(name).push(sample(invoke, batch));
    }
  }
  const timings = Object.fromEntries([...observations].map(([name, samples]) => {
    const sorted = samples.toSorted((a, b) => a - b);
    return [name, { median: sorted[sampleCount >> 1], min: sorted[0], max: sorted.at(-1), samples }];
  }));
  return { profile, operation, inputSizes, batch, timings };
}

const fixtureProfiles = new Set(readFileSync(vectors, 'ascii').split(/\r?\n/)
  .filter(line => line && !line.startsWith('#')).map(line => line.split('|', 1)[0]));
assert.deepEqual(new Set(workloads.map(({ profile }) => profile)), fixtureProfiles);
workloads.forEach(verify);
const results = workloads.map(measure);
const cpusInfo = cpus();
console.log(JSON.stringify({
  schemaVersion: 1,
  environment: {
    platform: process.platform, release: release(), arch: process.arch,
    cpu: cpusInfo[0]?.model ?? null, logicalCpus: cpusInfo.length,
    node: process.version, openssl: process.versions.openssl,
  },
  checks,
  sourceDigests,
  benchmarkSha256: crypto.createHash('sha256').update(readFileSync(new URL(import.meta.url))).digest('hex'),
  method: {
    inputClass: 'synthetic public data; fixed AES-GCM nonce for measurement only',
    workloads: results.length, profiles: fixtureProfiles.size,
    unit: 'microseconds per call', sampleCount, warmupBatches, order: 'rotated between samples',
    note: 'The direct Node baseline and the two wrappers share the OpenSSL provider. Measurements include API overhead and output allocation.',
  },
  checksum,
  results,
}, null, 2));
